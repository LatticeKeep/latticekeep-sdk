import { describe, it, expect, vi } from "vitest";
import {
  xdr,
  Keypair,
  Account,
  Address,
  Networks,
  Operation,
  SorobanDataBuilder,
  scValToNative,
} from "@stellar/stellar-sdk";
import type { rpc } from "@stellar/stellar-sdk";
import {
  createDummyHybridSignatures,
  SignerKind,
  MLDSA65_SIG_LENGTH,
  ED25519_SIG_LENGTH,
  decodeMlDsaSignatureData,
  createRpcServer,
  MainnetRefusedError,
  simulateHybridTransaction,
  SimulationError,
  generateEd25519Keypair,
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  generateMlDsaKeypair,
  verifyEd25519,
  verifyMlDsa,
  computeSorobanAuthPayloadHash,
  DEFAULT_VERIFIER_CONTEXT,
  assembleHybridAuthEntry,
} from "../src/index.js";
import type {
  SimulateHybridTransactionParams,
  DummySignerDescriptor,
  SignerSignatureInput,
} from "../src/index.js";

describe("createDummyHybridSignatures (simulator support)", () => {
  it("creates dummy signatures matching expected auth entry sizes", () => {
    const dummies = createDummyHybridSignatures([
      { signerId: new Uint8Array(32).fill(0x01), kind: SignerKind.Ed25519 },
      { signerId: new Uint8Array(32).fill(0x02), kind: SignerKind.MlDsa65 },
    ]);

    expect(dummies.length).toBe(2);
    expect(dummies[0]!.sigData.length).toBe(ED25519_SIG_LENGTH);

    const decoded = decodeMlDsaSignatureData(dummies[1]!.sigData);
    expect(decoded.publicKey.length).toBe(1952);
    expect(decoded.signature.length).toBe(MLDSA65_SIG_LENGTH);
  });
});

describe("createRpcServer", () => {
  it("creates server with default Testnet config", () => {
    const server = createRpcServer();
    expect(server).toBeDefined();
  });

  it("creates server with custom URL", () => {
    const server = createRpcServer({ rpcUrl: "http://localhost:8000" });
    expect(server).toBeDefined();
  });

  it("refuses Mainnet by default", () => {
    expect(() =>
      createRpcServer({
        networkPassphrase: "Public Global Stellar Network ; September 2015",
      }),
    ).toThrow(MainnetRefusedError);
  });

  it("allows Mainnet when explicitly opted in", () => {
    const server = createRpcServer({
      networkPassphrase: "Public Global Stellar Network ; September 2015",
      allowMainnet: true,
    });
    expect(server).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// Helpers for simulateHybridTransaction tests
// ---------------------------------------------------------------------------

const NETWORK = Networks.TESTNET;

function makeVaultAddress(): string {
  return Keypair.random().publicKey();
}

function makeInvokeContractArgs(contractAddr: string): xdr.InvokeContractArgs {
  return new xdr.InvokeContractArgs({
    contractAddress: new Address(contractAddr).toScAddress(),
    functionName: "execute",
    args: [],
  });
}

function makeHostFunction(contractAddr: string): xdr.HostFunction {
  return xdr.HostFunction.hostFunctionTypeInvokeContract(
    makeInvokeContractArgs(contractAddr),
  );
}

function makeOperation(contractAddr: string, source?: string): xdr.Operation {
  return Operation.invokeHostFunction({
    func: makeHostFunction(contractAddr),
    auth: [],
    source,
  });
}

function makeSourceAccount(): Account {
  return new Account(Keypair.random().publicKey(), "100");
}

function makeSignerDescriptors(): DummySignerDescriptor[] {
  return [
    { signerId: new Uint8Array(32).fill(0x01), kind: SignerKind.Ed25519 },
    { signerId: new Uint8Array(32).fill(0x02), kind: SignerKind.MlDsa65 },
  ];
}

function makeRootInvocation(
  contractAddr: string,
): xdr.SorobanAuthorizedInvocation {
  return new xdr.SorobanAuthorizedInvocation({
    function:
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        makeInvokeContractArgs(contractAddr),
      ),
    subInvocations: [],
  });
}

/**
 * Generate genuine Ed25519 + ML-DSA-65 signatures for the given auth parameters.
 */
function makeGenuineSignatures(params: {
  vaultAddress: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
}): {
  edKeypair: ReturnType<typeof generateEd25519Keypair>;
  mldsaKeypair: ReturnType<typeof generateMlDsaKeypair>;
  edSig: SignerSignatureInput;
  mldsaSig: SignerSignatureInput;
  combined: SignerSignatureInput[];
  payloadHash: Uint8Array;
} {
  const edKeypair = generateEd25519Keypair();
  const mldsaKeypair = generateMlDsaKeypair("ML-DSA-65");

  const payloadHash = computeSorobanAuthPayloadHash({
    networkPassphrase: NETWORK,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.invocation,
    address: params.vaultAddress,
  });

  const edSig = signAuthEntryWithEd25519({
    keypair: edKeypair,
    networkPassphrase: NETWORK,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.invocation,
    address: params.vaultAddress,
  });

  const mldsaSig = signAuthEntryWithMlDsa({
    level: "ML-DSA-65",
    secretKey: mldsaKeypair.secretKey,
    publicKey: mldsaKeypair.publicKey,
    networkPassphrase: NETWORK,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.invocation,
    address: params.vaultAddress,
  });

  return {
    edKeypair,
    mldsaKeypair,
    edSig,
    mldsaSig,
    combined: [edSig, mldsaSig],
    payloadHash,
  };
}

function makeVaultAuthEntry(
  vaultAddress: string,
): xdr.SorobanAuthorizationEntry {
  const inv = makeInvokeContractArgs(vaultAddress);
  const addrCreds = new xdr.SorobanAddressCredentials({
    address: new Address(vaultAddress).toScAddress(),
    nonce: xdr.Int64.fromString("42"),
    signatureExpirationLedger: 1000,
    signature: xdr.ScVal.scvVoid(),
  });
  const credentials =
    typeof xdr.SorobanCredentials.sorobanCredentialsAddressV2 === "function"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(addrCreds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(addrCreds);

  return new xdr.SorobanAuthorizationEntry({
    credentials,
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function:
        xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          inv,
        ),
      subInvocations: [],
    }),
  });
}

function makeSourceAccountAuthEntry(): xdr.SorobanAuthorizationEntry {
  const inv = new xdr.InvokeContractArgs({
    contractAddress: Address.contract(Buffer.alloc(32, 0xcc)).toScAddress(),
    functionName: "helper",
    args: [],
  });
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function:
        xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          inv,
        ),
      subInvocations: [],
    }),
  });
}

function makeSorobanTransactionData(
  instructions: number,
  readBytes: number,
  writeBytes: number,
  resourceFee?: number,
): SorobanDataBuilder {
  const builder = new SorobanDataBuilder().setResources(
    instructions,
    readBytes,
    writeBytes,
  );
  if (resourceFee !== undefined) {
    builder.setResourceFee(resourceFee);
  }
  return builder;
}

/**
 * Creates a fake transactionData that passes through assembleTransaction
 * (which needs a real SorobanTransactionData with valid XDR for setSorobanData)
 * but returns custom/broken data from toXdrObject() for extractMetrics testing.
 */
function makeFakeTransactionData(
  xdrObjectOverride: Record<string, unknown>,
): unknown {
  const realData = new SorobanDataBuilder().setResources(1, 1, 1);
  const realBuilt = realData.build();
  return {
    build() {
      return {
        toXDR: realBuilt.toXDR.bind(realBuilt),
        toXdr: realBuilt.toXDR.bind(realBuilt),
        toXdrObject() {
          return xdrObjectOverride;
        },
      };
    },
  };
}

interface MockServerOptions {
  pass1Auth?: xdr.SorobanAuthorizationEntry[];
  pass1Error?: string;
  pass2Error?: string;
  pass1Instructions?: number;
  pass1ReadBytes?: number;
  pass1WriteBytes?: number;
  pass2Instructions?: number;
  pass2ReadBytes?: number;
  pass2WriteBytes?: number;
  minResourceFee?: string;
  latestLedger?: number;
  pass2TransactionData?: unknown;
}

function createMockServer(opts: MockServerOptions = {}): rpc.Server {
  const {
    pass1Auth = [],
    pass1Error,
    pass2Error,
    pass1Instructions = 1000,
    pass1ReadBytes = 2000,
    pass1WriteBytes = 3000,
    pass2Instructions = 5000,
    pass2ReadBytes = 6000,
    pass2WriteBytes = 7000,
    minResourceFee = "50000",
    latestLedger = 500,
    pass2TransactionData,
  } = opts;

  let callCount = 0;

  const mockServer = {
    simulateTransaction: vi.fn(
      async (_tx: unknown, _addl?: unknown, _authMode?: string) => {
        callCount++;
        const isPass1 = callCount === 1;

        if (isPass1 && pass1Error) {
          return {
            id: "1",
            _parsed: true,
            latestLedger,
            error: pass1Error,
          } as unknown as rpc.Api.SimulateTransactionErrorResponse;
        }

        if (!isPass1 && pass2Error) {
          return {
            id: "2",
            _parsed: true,
            latestLedger,
            error: pass2Error,
          } as unknown as rpc.Api.SimulateTransactionErrorResponse;
        }

        const instrCount = isPass1 ? pass1Instructions : pass2Instructions;
        const rBytes = isPass1 ? pass1ReadBytes : pass2ReadBytes;
        const wBytes = isPass1 ? pass1WriteBytes : pass2WriteBytes;

        const txData =
          !isPass1 && pass2TransactionData !== undefined
            ? pass2TransactionData
            : makeSorobanTransactionData(
                instrCount,
                rBytes,
                wBytes,
                parseInt(minResourceFee, 10),
              );

        return {
          id: String(callCount),
          _parsed: true,
          latestLedger,
          minResourceFee,
          transactionData: txData,
          result: {
            auth: isPass1 ? [...pass1Auth] : [...pass1Auth],
            retval: xdr.ScVal.scvVoid(),
          },
          cost: { cpuInsns: String(instrCount), memBytes: "0" },
          events: isPass1 ? [] : [{ type: "contract", data: "test" }],
        } as unknown as rpc.Api.SimulateTransactionSuccessResponse;
      },
    ),

    getLatestLedger: vi.fn(async () => ({
      id: "1",
      protocolVersion: 30,
      sequence: latestLedger,
    })),
  } as unknown as rpc.Server;

  return mockServer;
}

function baseParams(
  server: rpc.Server,
  vaultAddress: string,
  overrides: Partial<SimulateHybridTransactionParams> = {},
): SimulateHybridTransactionParams {
  return {
    server,
    networkPassphrase: NETWORK,
    sourceAccount: makeSourceAccount(),
    vaultAddress,
    operation: makeOperation(vaultAddress),
    signerDescriptors: makeSignerDescriptors(),
    fee: "10000000",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// simulateHybridTransaction tests
// ---------------------------------------------------------------------------

describe("simulateHybridTransaction", () => {
  describe("pass-1 simulation (recording)", () => {
    it("calls simulateTransaction with 'record' mode on pass 1", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      await simulateHybridTransaction(baseParams(server, vaultAddr));

      expect(server.simulateTransaction).toHaveBeenCalledTimes(2);
      const firstCall = vi.mocked(server.simulateTransaction).mock.calls[0]!;
      expect(firstCall[2]).toBe("record");
    });

    it("throws SimulationError when pass-1 returns an error", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Error: "HostError: Error(Contract, #100)",
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(SimulationError);
    });

    it("throws when pass-1 returns no vault auth entry", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeSourceAccountAuthEntry()],
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(
        /did not return an address-credential authorization entry/,
      );
    });
  });

  describe("auth entry construction", () => {
    it("passes vault auth entries through assembleHybridAuthEntry", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.authEntries.length).toBe(1);

      const creds = result.authEntries[0]!.credentials;
      const credType = creds.switch?.() ?? creds.type;
      const typeName = typeof credType === "string" ? credType : credType?.name;
      expect(
        typeName === "sorobanCredentialsAddressV2" ||
          typeName === "sorobanCredentialsAddress",
      ).toBe(true);
    });

    it("preserves non-vault auth entries unchanged", async () => {
      const vaultAddr = makeVaultAddress();
      const sourceEntry = makeSourceAccountAuthEntry();
      const server = createMockServer({
        pass1Auth: [sourceEntry, makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.authEntries.length).toBeGreaterThanOrEqual(1);
    });

    it("uses dummy signatures when no signatures supplied", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: undefined }),
      );
      expect(result.authChecksEnforced).toBe(false);
    });
  });

  describe("pass-2 simulation", () => {
    it("uses 'record' mode when signatures are placeholders (auto)", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: dummies }),
      );

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("record");
    });

    it("uses 'enforce' mode when signatures are real (auto)", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("enforce");
    });

    it("throws SimulationError when pass-2 returns an error", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2Error: "HostError: Error(Contract, #200)",
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(SimulationError);
    });
  });

  describe("authMode parameter", () => {
    it("authMode='record' always uses recording mode regardless of signatures", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          signatures: sigs.combined,
          authMode: "record",
        }),
      );

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("record");
      expect(result.authChecksEnforced).toBe(false);
    });

    it("authMode='enforce' with real sigs uses enforcing mode", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          signatures: sigs.combined,
          authMode: "enforce",
        }),
      );

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("enforce");
      expect(result.authChecksEnforced).toBe(true);
    });

    it("authMode='enforce' rejects placeholder signatures", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      await expect(
        simulateHybridTransaction(
          baseParams(server, vaultAddr, {
            signatures: dummies,
            authMode: "enforce",
          }),
        ),
      ).rejects.toThrow(/requires real signatures/);
    });

    it("authMode='enforce' rejects empty signatures", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      await expect(
        simulateHybridTransaction(
          baseParams(server, vaultAddr, {
            signatures: [],
            authMode: "enforce",
          }),
        ),
      ).rejects.toThrow(/requires real signatures but none/);
    });
  });

  describe("authChecksEnforced result flag", () => {
    it("is true when real signatures used with auto mode", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );
      expect(result.authChecksEnforced).toBe(true);
    });

    it("is false when placeholder signatures used with auto mode", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: dummies }),
      );
      expect(result.authChecksEnforced).toBe(false);
    });

    it("is false when no signatures supplied (defaults to dummies)", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.authChecksEnforced).toBe(false);
    });
  });

  describe("transaction sequence preservation", () => {
    it("pass-2 transaction has same sequence as pass-1", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const sourceAccount = makeSourceAccount();

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { sourceAccount }),
      );

      const firstCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[0]![0] as {
        sequence: string;
      };
      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        sequence: string;
      };
      expect(firstCallTx.sequence).toBe(secondCallTx.sequence);
    });
  });

  describe("resource metrics extraction", () => {
    it("extracts CPU instructions from pass-2 response", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2Instructions: 12345,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.cpuInstructions).toBe(12345);
    });

    it("extracts read bytes from pass-2 response", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2ReadBytes: 54321,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.readBytes).toBe(54321);
    });

    it("extracts write bytes from pass-2 response", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2WriteBytes: 9999,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.writeBytes).toBe(9999);
    });

    it("extracts minResourceFee from pass-2 response", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: "123456",
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.minResourceFeeStroops).toBe(BigInt("123456"));
    });

    it("fee breakdown: independently expected values with known inputs", async () => {
      // Known inputs: inputFee = 10_000_000, resourceFee = 50_000
      // assembleTransaction confirmed behavior: total = inputFee + resourceFee
      const inputFee = "10000000";
      const resourceFee = "50000";
      const expectedResourceFee = 50_000n;
      const expectedInclusionFee = 10_000_000n;
      const expectedTotalFee = 10_050_000n;

      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: resourceFee,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { fee: inputFee }),
      );

      expect(result.metrics.minResourceFeeStroops).toBe(expectedResourceFee);
      expect(result.metrics.inclusionFeeStroops).toBe(expectedInclusionFee);
      expect(result.metrics.totalFeeStroops).toBe(expectedTotalFee);
      expect(result.metrics.totalFeeStroops).toBe(
        BigInt(result.transaction.fee),
      );
    });

    it("fee breakdown: different input values produce correct independent totals", async () => {
      // Second independent test: inputFee = 5_000_000, resourceFee = 75_000
      const inputFee = "5000000";
      const resourceFee = "75000";
      const expectedResourceFee = 75_000n;
      const expectedInclusionFee = 5_000_000n;
      const expectedTotalFee = 5_075_000n;

      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: resourceFee,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { fee: inputFee }),
      );

      expect(result.metrics.minResourceFeeStroops).toBe(expectedResourceFee);
      expect(result.metrics.inclusionFeeStroops).toBe(expectedInclusionFee);
      expect(result.metrics.totalFeeStroops).toBe(expectedTotalFee);
      expect(result.metrics.totalFeeStroops).toBe(
        BigInt(result.transaction.fee),
      );
    });

    it("no double-counting: total fee matches assembled tx.fee exactly", async () => {
      const inputFee = "2000000";
      const resourceFee = "123456";
      const expectedTotal = 2_123_456n;

      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: resourceFee,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { fee: inputFee }),
      );

      expect(result.metrics.totalFeeStroops).toBe(expectedTotal);
      expect(result.metrics.totalFeeStroops).toBe(
        BigInt(result.transaction.fee),
      );
      expect(
        result.metrics.inclusionFeeStroops +
          result.metrics.minResourceFeeStroops,
      ).toBe(expectedTotal);
    });

    it("large fee values within uint32 range remain exact using bigint", async () => {
      const inputFee = "100";
      const largeFee = "4000000000";
      const expectedResourceFee = 4_000_000_000n;
      const expectedInclusionFee = 100n;
      const expectedTotalFee = 4_000_000_100n;

      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: largeFee,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { fee: inputFee }),
      );

      expect(result.metrics.minResourceFeeStroops).toBe(expectedResourceFee);
      expect(result.metrics.inclusionFeeStroops).toBe(expectedInclusionFee);
      expect(result.metrics.totalFeeStroops).toBe(expectedTotalFee);
      expect(result.metrics.totalFeeStroops).toBe(
        BigInt(result.transaction.fee),
      );
    });

    it("deprecated estimatedFeeStroops is exactly minResourceFeeStroops", async () => {
      const resourceFee = "99999";
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        minResourceFee: resourceFee,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );

      expect(result.metrics.estimatedFeeStroops).toBe(99_999n);
      expect(result.metrics.estimatedFeeStroops).toBe(
        result.metrics.minResourceFeeStroops,
      );
    });

    it("metrics are not hardcoded zeros", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2Instructions: 5000,
        pass2ReadBytes: 6000,
        pass2WriteBytes: 7000,
        minResourceFee: "50000",
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.cpuInstructions).not.toBe(0);
      expect(result.metrics.readBytes).not.toBe(0);
      expect(result.metrics.writeBytes).not.toBe(0);
      expect(result.metrics.minResourceFeeStroops).not.toBe(BigInt(0));
      expect(result.metrics.totalFeeStroops).not.toBe(BigInt(0));
      expect(result.metrics.envelopeBytes).toBeGreaterThan(0);
    });

    it("computes envelope bytes from assembled transaction", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.envelopeBytes).toBeGreaterThan(0);
    });

    it("returns exact measurements from valid resource data", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2Instructions: 99999,
        pass2ReadBytes: 88888,
        pass2WriteBytes: 77777,
        minResourceFee: "66666",
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.metrics.cpuInstructions).toBe(99999);
      expect(result.metrics.readBytes).toBe(88888);
      expect(result.metrics.writeBytes).toBe(77777);
      expect(result.metrics.minResourceFeeStroops).toBe(BigInt(66666));
    });
  });

  describe("missing resource metrics (Phase 2)", () => {
    it("throws when transactionData is missing", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: null,
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/transactionData is missing/);
    });

    it("throws when transactionData is undefined", async () => {
      const vaultAddr = makeVaultAddress();

      // undefined triggers the default in createMockServer, so we need a custom mock
      let callCount = 0;
      const customServer = {
        simulateTransaction: vi.fn(async () => {
          callCount++;
          if (callCount === 1) {
            return {
              id: "1",
              _parsed: true,
              latestLedger: 500,
              minResourceFee: "50000",
              transactionData: makeSorobanTransactionData(1000, 2000, 3000),
              result: {
                auth: [makeVaultAuthEntry(vaultAddr)],
                retval: xdr.ScVal.scvVoid(),
              },
              cost: { cpuInsns: "1000", memBytes: "0" },
              events: [],
            };
          }
          return {
            id: "2",
            _parsed: true,
            latestLedger: 500,
            minResourceFee: "50000",
            transactionData: undefined,
            result: {
              auth: [],
              retval: xdr.ScVal.scvVoid(),
            },
            cost: { cpuInsns: "1000", memBytes: "0" },
            events: [],
          };
        }),
        getLatestLedger: vi.fn(async () => ({
          id: "1",
          protocolVersion: 30,
          sequence: 500,
        })),
      } as unknown as rpc.Server;

      await expect(
        simulateHybridTransaction(baseParams(customServer, vaultAddr)),
      ).rejects.toThrow(/transactionData is missing/);
    });

    it("throws when resources structure is missing", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: makeFakeTransactionData({ resourceFee: "100" }),
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/no resources structure/);
    });

    it("throws when CPU instructions are missing", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: makeFakeTransactionData({
          resources: { diskReadBytes: 100, writeBytes: 100 },
          resourceFee: "100",
        }),
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/missing CPU instructions/);
    });

    it("throws when disk read bytes are missing", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: makeFakeTransactionData({
          resources: { instructions: 100, writeBytes: 100 },
          resourceFee: "100",
        }),
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/missing disk read bytes/);
    });

    it("throws when write bytes are missing", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: makeFakeTransactionData({
          resources: { instructions: 100, diskReadBytes: 100 },
          resourceFee: "100",
        }),
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/missing write bytes/);
    });

    it("throws when minResourceFee is missing", async () => {
      const vaultAddr = makeVaultAddress();

      let callCount = 0;
      const server = {
        simulateTransaction: vi.fn(async () => {
          callCount++;
          if (callCount === 1) {
            return {
              id: "1",
              _parsed: true,
              latestLedger: 500,
              minResourceFee: "50000",
              transactionData: makeSorobanTransactionData(1000, 2000, 3000),
              result: {
                auth: [makeVaultAuthEntry(vaultAddr)],
                retval: xdr.ScVal.scvVoid(),
              },
              cost: { cpuInsns: "1000", memBytes: "0" },
              events: [],
            };
          }
          return {
            id: "2",
            _parsed: true,
            latestLedger: 500,
            minResourceFee: undefined,
            transactionData: makeSorobanTransactionData(1000, 2000, 3000),
            result: { auth: [], retval: xdr.ScVal.scvVoid() },
            cost: { cpuInsns: "1000", memBytes: "0" },
            events: [],
          };
        }),
        getLatestLedger: vi.fn(async () => ({
          id: "1",
          protocolVersion: 30,
          sequence: 500,
        })),
      } as unknown as rpc.Server;

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/missing minResourceFee/);
    });

    it("throws when minResourceFee is malformed", async () => {
      const vaultAddr = makeVaultAddress();

      let callCount = 0;
      const server = {
        simulateTransaction: vi.fn(async () => {
          callCount++;
          if (callCount === 1) {
            return {
              id: "1",
              _parsed: true,
              latestLedger: 500,
              minResourceFee: "50000",
              transactionData: makeSorobanTransactionData(1000, 2000, 3000),
              result: {
                auth: [makeVaultAuthEntry(vaultAddr)],
                retval: xdr.ScVal.scvVoid(),
              },
              cost: { cpuInsns: "1000", memBytes: "0" },
              events: [],
            };
          }
          return {
            id: "2",
            _parsed: true,
            latestLedger: 500,
            minResourceFee: "not-a-number",
            transactionData: makeSorobanTransactionData(1000, 2000, 3000),
            result: { auth: [], retval: xdr.ScVal.scvVoid() },
            cost: { cpuInsns: "1000", memBytes: "0" },
            events: [],
          };
        }),
        getLatestLedger: vi.fn(async () => ({
          id: "1",
          protocolVersion: 30,
          sequence: 500,
        })),
      } as unknown as rpc.Server;

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(/minResourceFee is malformed/);
    });

    it("does not silently represent unavailable measurements as zero", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2TransactionData: makeFakeTransactionData({ resourceFee: "100" }),
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow(SimulationError);
    });
  });

  describe("enforcing mode: auth entries inserted into pass-2 operation", () => {
    it("pass-2 operation includes hybrid auth entries in enforcing mode", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ auth: unknown[]; type: string }>;
      };
      expect(secondCallTx.operations[0]!.type).toBe("invokeHostFunction");
      expect(secondCallTx.operations[0]!.auth.length).toBeGreaterThan(0);
    });
  });

  describe("recording mode: pass-2 sends empty auth", () => {
    it("pass-2 operation has no auth entries in recording mode", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: dummies }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ auth: unknown[]; type: string }>;
      };
      expect(secondCallTx.operations[0]!.auth.length).toBe(0);
    });
  });

  describe("result structure", () => {
    it("returns a Transaction object", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(result.transaction).toBeDefined();
      expect(typeof result.transaction.toXDR).toBe("function");
    });

    it("returns auth entries array", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(Array.isArray(result.authEntries)).toBe(true);
    });

    it("returns metrics with all expected fields", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      const m = result.metrics;
      expect(typeof m.cpuInstructions).toBe("number");
      expect(typeof m.readBytes).toBe("number");
      expect(typeof m.writeBytes).toBe("number");
      expect(typeof m.minResourceFeeStroops).toBe("bigint");
      expect(typeof m.inclusionFeeStroops).toBe("bigint");
      expect(typeof m.totalFeeStroops).toBe("bigint");
      expect(typeof m.estimatedFeeStroops).toBe("bigint");
      expect(typeof m.envelopeBytes).toBe("number");
      expect(Array.isArray(m.events)).toBe(true);
    });
  });

  describe("signatureExpirationLedger", () => {
    it("defaults to latestLedger + 100 when not supplied", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        latestLedger: 500,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr),
      );
      expect(server.getLatestLedger).toHaveBeenCalled();
      expect(result.authEntries.length).toBe(1);
    });

    it("uses supplied signatureExpirationLedger", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatureExpirationLedger: 999 }),
      );
      expect(result.authEntries.length).toBe(1);
    });
  });

  describe("error parsing", () => {
    it("parses contract error codes from simulation failures", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Error: "HostError: Error(Contract, #100)",
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      try {
        await simulateHybridTransaction(baseParams(server, vaultAddr));
        expect.fail("should have thrown");
      } catch (e) {
        expect(e).toBeInstanceOf(SimulationError);
        const se = e as SimulationError;
        expect(se.message).toContain("100");
      }
    });

    it("handles non-contract errors gracefully", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Error: "Some generic RPC error",
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      await expect(
        simulateHybridTransaction(baseParams(server, vaultAddr)),
      ).rejects.toThrow("Some generic RPC error");
    });
  });

  describe("placeholder signature detection", () => {
    it("detects all-zero Ed25519 signature as placeholder", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const placeholders: SignerSignatureInput[] = [
        {
          signerId: new Uint8Array(32).fill(0x01),
          sigData: new Uint8Array(64).fill(0),
        },
      ];

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: placeholders }),
      );
      expect(result.authChecksEnforced).toBe(false);
    });

    it("detects even a single non-zero byte as real", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const almostPlaceholder = new Uint8Array(64).fill(0);
      almostPlaceholder[63] = 1;
      const sigs: SignerSignatureInput[] = [
        { signerId: new Uint8Array(32).fill(0x01), sigData: almostPlaceholder },
      ];

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs }),
      );
      expect(result.authChecksEnforced).toBe(true);
    });

    it("treats empty signatures array as placeholder (recording mode)", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: [] }),
      );
      expect(result.authChecksEnforced).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // Phase 1: Operation source account preservation
  // -------------------------------------------------------------------------
  describe("operation source account preservation (Phase 1)", () => {
    it("operation without explicit source remains without one", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const op = makeOperation(vaultAddr); // no source
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { operation: op }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ source: string | undefined }>;
      };
      expect(secondCallTx.operations[0]!.source).toBeUndefined();
    });

    it("operation with explicit source retains that source in pass-2", async () => {
      const vaultAddr = makeVaultAddress();
      const opSource = Keypair.random().publicKey();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const op = makeOperation(vaultAddr, opSource);
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { operation: op }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ source: string | undefined }>;
      };
      expect(secondCallTx.operations[0]!.source).toBe(opSource);
    });

    it("preserves source XDR byte-for-byte in enforcing mode", async () => {
      const vaultAddr = makeVaultAddress();
      const opSource = Keypair.random().publicKey();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const originalOp = makeOperation(vaultAddr, opSource);
      // xdr.Operation uses property access, not method calls
      const originalSourceXdr = (
        originalOp.sourceAccount as xdr.MuxedAccount
      ).toXDR("hex");
      const originalFuncXdr = (
        Operation.fromXDRObject(originalOp) as { func: xdr.HostFunction }
      ).func.toXDR("hex");

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          operation: originalOp,
          signatures: sigs.combined,
        }),
      );

      const pass2Tx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        toEnvelope(): xdr.TransactionEnvelope;
        operations: Array<{
          source: string | undefined;
          type: string;
          func: xdr.HostFunction;
        }>;
      };

      // String-level check
      expect(pass2Tx.operations[0]!.source).toBe(opSource);
      expect(pass2Tx.operations[0]!.type).toBe("invokeHostFunction");

      // XDR byte-level comparison of source account
      const env = pass2Tx.toEnvelope() as unknown as {
        v1: { tx: { operations: Array<{ sourceAccount: xdr.MuxedAccount }> } };
      };
      const pass2SourceXdr =
        env.v1.tx.operations[0]!.sourceAccount.toXDR("hex");
      expect(pass2SourceXdr).toBe(originalSourceXdr);

      // XDR byte-level comparison of host function
      const pass2FuncXdr = pass2Tx.operations[0]!.func.toXDR("hex");
      expect(pass2FuncXdr).toBe(originalFuncXdr);
    });

    it("preserves source XDR byte-for-byte in recording mode", async () => {
      const vaultAddr = makeVaultAddress();
      const opSource = Keypair.random().publicKey();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const originalOp = makeOperation(vaultAddr, opSource);
      const originalSourceXdr = (
        originalOp.sourceAccount as xdr.MuxedAccount
      ).toXDR("hex");
      const originalFuncXdr = (
        Operation.fromXDRObject(originalOp) as { func: xdr.HostFunction }
      ).func.toXDR("hex");

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          operation: originalOp,
          signatures: dummies,
        }),
      );

      const pass2Tx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        toEnvelope(): xdr.TransactionEnvelope;
        operations: Array<{
          source: string | undefined;
          func: xdr.HostFunction;
        }>;
      };

      // XDR byte-level comparison
      const env = pass2Tx.toEnvelope() as unknown as {
        v1: { tx: { operations: Array<{ sourceAccount: xdr.MuxedAccount }> } };
      };
      const pass2SourceXdr =
        env.v1.tx.operations[0]!.sourceAccount.toXDR("hex");
      expect(pass2SourceXdr).toBe(originalSourceXdr);

      const pass2FuncXdr = pass2Tx.operations[0]!.func.toXDR("hex");
      expect(pass2FuncXdr).toBe(originalFuncXdr);
    });

    it("preserves the original host function and args unchanged", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const originalOp = makeOperation(vaultAddr);
      const originalParsed = Operation.fromXDRObject(originalOp) as {
        func: xdr.HostFunction;
      };
      const originalFuncXdr = originalParsed.func.toXDR("base64");

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { operation: originalOp }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ func: xdr.HostFunction }>;
      };
      const pass2FuncXdr = secondCallTx.operations[0]!.func.toXDR("base64");
      expect(pass2FuncXdr).toBe(originalFuncXdr);
    });

    it("recording mode also preserves the original operation source", async () => {
      const vaultAddr = makeVaultAddress();
      const opSource = Keypair.random().publicKey();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          operation: makeOperation(vaultAddr, opSource),
          signatures: dummies,
        }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{ source: string | undefined }>;
      };
      expect(secondCallTx.operations[0]!.source).toBe(opSource);
    });

    it("new auth entries are inserted without changing the operation source", async () => {
      const vaultAddr = makeVaultAddress();
      const opSource = Keypair.random().publicKey();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, {
          operation: makeOperation(vaultAddr, opSource),
          signatures: sigs.combined,
        }),
      );

      const secondCallTx = vi.mocked(server.simulateTransaction).mock
        .calls[1]![0] as {
        operations: Array<{
          source: string | undefined;
          auth: unknown[];
          type: string;
        }>;
      };
      const pass2Op = secondCallTx.operations[0]!;
      expect(pass2Op.source).toBe(opSource);
      expect(pass2Op.auth.length).toBeGreaterThan(0);
      expect(pass2Op.type).toBe("invokeHostFunction");
    });
  });

  // -------------------------------------------------------------------------
  // Phase 4: Genuine cryptographic signature tests
  // -------------------------------------------------------------------------
  describe("genuine cryptographic signatures (Phase 4)", () => {
    it("genuine Ed25519 signature verifies against the expected auth hash", () => {
      const vaultAddr = makeVaultAddress();
      const invocation = makeRootInvocation(vaultAddr);

      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const pubKeyBytes = Uint8Array.from(sigs.edKeypair.rawPublicKey());
      const verified = verifyEd25519(
        pubKeyBytes,
        sigs.payloadHash,
        sigs.edSig.sigData,
      );
      expect(verified).toBe(true);
    });

    it("genuine ML-DSA-65 signature verifies against the expected auth hash", () => {
      const vaultAddr = makeVaultAddress();
      const invocation = makeRootInvocation(vaultAddr);

      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const decoded = decodeMlDsaSignatureData(sigs.mldsaSig.sigData);
      const verified = verifyMlDsa(
        "ML-DSA-65",
        decoded.publicKey,
        sigs.payloadHash,
        decoded.signature,
        { context: DEFAULT_VERIFIER_CONTEXT },
      );
      expect(verified).toBe(true);
    });

    it("both signatures assemble into a hybrid authorization entry", () => {
      const vaultAddr = makeVaultAddress();
      const invocation = makeRootInvocation(vaultAddr);

      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const entry = assembleHybridAuthEntry({
        rootInvocation: invocation,
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        signatures: sigs.combined,
      });

      expect(entry).toBeDefined();
      const entryXdr = entry.toXDR("base64");
      expect(entryXdr.length).toBeGreaterThan(0);
    });

    it("enforcing pass-2 operation contains genuine signature data", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );

      expect(result.authChecksEnforced).toBe(true);
      expect(result.authEntries.length).toBe(1);
      const entryXdr = result.authEntries[0]!.toXDR("base64");
      expect(entryXdr.length).toBeGreaterThan(0);
    });

    it("enforcing mode is selected for genuine signature inputs", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("enforce");
    });

    it("placeholder signatures are not treated as genuine", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const dummies = createDummyHybridSignatures(makeSignerDescriptors());
      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: dummies }),
      );

      expect(result.authChecksEnforced).toBe(false);
      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("record");
    });

    it("mutated Ed25519 signature reaches pass-2 XDR and is rejected by cryptographic verification", async () => {
      const vaultAddr = makeVaultAddress();
      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      // Verify originals are valid
      const edPub = Uint8Array.from(sigs.edKeypair.rawPublicKey());
      expect(verifyEd25519(edPub, sigs.payloadHash, sigs.edSig.sigData)).toBe(
        true,
      );
      const decodedMlDsa = decodeMlDsaSignatureData(sigs.mldsaSig.sigData);
      expect(
        verifyMlDsa(
          "ML-DSA-65",
          decodedMlDsa.publicKey,
          sigs.payloadHash,
          decodedMlDsa.signature,
          { context: DEFAULT_VERIFIER_CONTEXT },
        ),
      ).toBe(true);

      // Mutate the Ed25519 signature (flip one byte)
      const mutatedEdSigData = new Uint8Array(sigs.edSig.sigData);
      mutatedEdSigData[0] = mutatedEdSigData[0]! ^ 0xff;
      expect(verifyEd25519(edPub, sigs.payloadHash, mutatedEdSigData)).toBe(
        false,
      );

      const mutatedSigs: SignerSignatureInput[] = [
        { signerId: sigs.edSig.signerId, sigData: mutatedEdSigData },
        sigs.mldsaSig,
      ];

      // Inspecting mock that extracts and cryptographically verifies
      // the actual signature data from the pass-2 XDR auth entries.
      let callCount = 0;
      const inspectingServer = {
        simulateTransaction: vi.fn(
          async (tx: unknown, _addl?: unknown, authMode?: string) => {
            callCount++;
            if (callCount === 1) {
              return {
                id: "1",
                _parsed: true,
                latestLedger: 500,
                minResourceFee: "50000",
                transactionData: makeSorobanTransactionData(
                  1000,
                  2000,
                  3000,
                  50000,
                ),
                result: {
                  auth: [makeVaultAuthEntry(vaultAddr)],
                  retval: xdr.ScVal.scvVoid(),
                },
                cost: { cpuInsns: "1000", memBytes: "0" },
                events: [],
              };
            }

            // --- Pass 2: extract and verify actual XDR signature data ---
            expect(authMode).toBe("enforce");

            const txObj = tx as {
              operations: Array<{
                auth: xdr.SorobanAuthorizationEntry[];
              }>;
            };
            const authEntries = txObj.operations[0]!.auth;
            expect(authEntries.length).toBeGreaterThan(0);

            // Find the vault auth entry with address credentials
            const vaultEntry = authEntries.find((e) => {
              const ct = e.credentials.type;
              return (
                ct === "sorobanCredentialsAddress" ||
                ct === "sorobanCredentialsAddressV2"
              );
            });
            expect(vaultEntry).toBeDefined();

            // Extract the signature ScVal from the credentials
            const creds = vaultEntry!.credentials;
            const addrCreds =
              (creds as Record<string, unknown>).addressV2 ??
              (creds as Record<string, unknown>).address;
            expect(addrCreds).toBeDefined();
            const sigScVal = (addrCreds as { signature: xdr.ScVal }).signature;
            expect(sigScVal.type).toBe("scvVec");

            // Decode the signature vec using scValToNative
            const sigVec = scValToNative(sigScVal) as Array<{
              sig_data: Buffer;
              signer_id: Buffer;
            }>;
            expect(sigVec.length).toBe(2);

            // The signer entries are sorted by signer_id. Identify each
            // by matching against the known Ed25519 and ML-DSA signer IDs.
            const edSignerId = Buffer.from(sigs.edSig.signerId);
            const mldsaSignerId = Buffer.from(sigs.mldsaSig.signerId);

            const extractedEdEntry = sigVec.find(
              (s) => Buffer.from(s.signer_id).compare(edSignerId) === 0,
            );
            const extractedMlDsaEntry = sigVec.find(
              (s) => Buffer.from(s.signer_id).compare(mldsaSignerId) === 0,
            );

            expect(extractedEdEntry).toBeDefined();
            expect(extractedMlDsaEntry).toBeDefined();

            // Verify the Ed25519 signature bytes are the MUTATED bytes
            const extractedEdSig = Uint8Array.from(extractedEdEntry!.sig_data);
            expect(extractedEdSig.length).toBe(ED25519_SIG_LENGTH);
            expect(
              Buffer.from(extractedEdSig).compare(
                Buffer.from(mutatedEdSigData),
              ),
            ).toBe(0);
            // Confirm it is NOT the original valid signature
            expect(
              Buffer.from(extractedEdSig).compare(
                Buffer.from(sigs.edSig.sigData),
              ),
            ).not.toBe(0);

            // Verify the ML-DSA sigData bytes match the genuine ones
            const extractedMlDsaSigData = Uint8Array.from(
              extractedMlDsaEntry!.sig_data,
            );
            expect(
              Buffer.from(extractedMlDsaSigData).compare(
                Buffer.from(sigs.mldsaSig.sigData),
              ),
            ).toBe(0);

            // Cryptographically verify: Ed25519 must FAIL
            const edVerified = verifyEd25519(
              edPub,
              sigs.payloadHash,
              extractedEdSig,
            );
            expect(edVerified).toBe(false);

            // Cryptographically verify: ML-DSA must PASS
            const decodedExtractedMlDsa = decodeMlDsaSignatureData(
              extractedMlDsaSigData,
            );
            const mldsaVerified = verifyMlDsa(
              "ML-DSA-65",
              decodedExtractedMlDsa.publicKey,
              sigs.payloadHash,
              decodedExtractedMlDsa.signature,
              { context: DEFAULT_VERIFIER_CONTEXT },
            );
            expect(mldsaVerified).toBe(true);

            // Rejection is based on the actual cryptographic failure
            return {
              id: "2",
              _parsed: true,
              latestLedger: 500,
              error: edVerified
                ? undefined
                : "HostError: Error(Contract, #3) — authorization check failed: Ed25519 signature verification failed",
            } as unknown as rpc.Api.SimulateTransactionErrorResponse;
          },
        ),
        getLatestLedger: vi.fn(async () => ({
          id: "1",
          protocolVersion: 30,
          sequence: 500,
        })),
      } as unknown as rpc.Server;

      await expect(
        simulateHybridTransaction(
          baseParams(inspectingServer, vaultAddr, {
            signatures: mutatedSigs,
          }),
        ),
      ).rejects.toThrow(SimulationError);

      // Exactly 2 calls — no fallback to recording mode
      expect(inspectingServer.simulateTransaction).toHaveBeenCalledTimes(2);
      const secondCall = vi.mocked(inspectingServer.simulateTransaction).mock
        .calls[1]!;
      expect(secondCall[2]).toBe("enforce");
    });

    it("RPC errors propagate from enforcing simulation without retry", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
        pass2Error: "HostError: Error(Contract, #3) — authorization failed",
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      await expect(
        simulateHybridTransaction(
          baseParams(server, vaultAddr, { signatures: sigs.combined }),
        ),
      ).rejects.toThrow(SimulationError);

      const secondCall = vi.mocked(server.simulateTransaction).mock.calls[1]!;
      expect(secondCall[2]).toBe("enforce");
    });

    it("authChecksEnforced is true only after successful enforcing simulation", async () => {
      const vaultAddr = makeVaultAddress();
      const server = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });

      const invocation = makeRootInvocation(vaultAddr);
      const sigs = makeGenuineSignatures({
        vaultAddress: vaultAddr,
        nonce: BigInt(42),
        signatureExpirationLedger: 600,
        invocation,
      });

      const result = await simulateHybridTransaction(
        baseParams(server, vaultAddr, { signatures: sigs.combined }),
      );
      expect(result.authChecksEnforced).toBe(true);

      // Recording mode should NOT have authChecksEnforced
      const server2 = createMockServer({
        pass1Auth: [makeVaultAuthEntry(vaultAddr)],
      });
      const result2 = await simulateHybridTransaction(
        baseParams(server2, vaultAddr),
      );
      expect(result2.authChecksEnforced).toBe(false);
    });
  });
});
