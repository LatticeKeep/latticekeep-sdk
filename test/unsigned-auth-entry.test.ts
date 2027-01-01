import { describe, it, expect } from "vitest";
import {
  xdr,
  Keypair,
  Networks,
  Address,
  hash,
  buildAuthorizationEntryPreimage,
} from "@stellar/stellar-sdk";
import {
  computeSorobanAuthPayloadHash,
  buildUnsignedAuthEntry,
  assembleHybridAuthEntry,
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  generateEd25519Keypair,
  generateMlDsaKeypair,
  verifyEd25519,
  verifyMlDsa,
  decodeMlDsaSignatureData,
} from "../src/index.js";
import type { BuildUnsignedAuthEntryParams } from "../src/index.js";

function makeDummyInvocation(): xdr.SorobanAuthorizedInvocation {
  const contractFn = new xdr.InvokeContractArgs({
    contractAddress: Address.contract(Buffer.alloc(32, 0xab)).toScAddress(),
    functionName: "transfer",
    args: [],
  });
  return new xdr.SorobanAuthorizedInvocation({
    function:
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        contractFn,
      ),
    subInvocations: [],
  });
}

const hasV2 =
  typeof xdr.SorobanCredentials.sorobanCredentialsAddressV2 === "function";

describe("buildUnsignedAuthEntry", () => {
  const baseParams: BuildUnsignedAuthEntryParams = {
    rootInvocation: makeDummyInvocation(),
    vaultAddress: Keypair.random().publicKey(),
    nonce: 12345n,
    signatureExpirationLedger: 1000,
    networkPassphrase: Networks.TESTNET,
  };

  it("creates V2 credentials with the current Stellar SDK", () => {
    const { authEntry } = buildUnsignedAuthEntry(baseParams);
    const roundtrip = xdr.SorobanAuthorizationEntry.fromXDR(authEntry.toXDR());
    if (hasV2) {
      expect(roundtrip.credentials.type).toBe("sorobanCredentialsAddressV2");
    } else {
      expect(roundtrip.credentials.type).toBe("sorobanCredentialsAddress");
    }
  });

  it("returns the exact Testnet network passphrase in payload params", () => {
    const { payloadParams } = buildUnsignedAuthEntry(baseParams);
    expect(payloadParams.networkPassphrase).toBe(Networks.TESTNET);
  });

  it("returns the vault address in payload params for V2", () => {
    if (!hasV2) return;
    const { payloadParams } = buildUnsignedAuthEntry(baseParams);
    expect(payloadParams.address).toBe(baseParams.vaultAddress);
  });

  it("payload hash matches independently constructed preimage", () => {
    const { authEntry, payloadParams } = buildUnsignedAuthEntry(baseParams);
    const sdkHash = computeSorobanAuthPayloadHash(payloadParams);

    const sdkPreimage = buildAuthorizationEntryPreimage(
      authEntry,
      baseParams.signatureExpirationLedger,
      baseParams.networkPassphrase,
    );
    const expectedHash = hash(sdkPreimage.toXDR());

    expect(Buffer.from(sdkHash)).toEqual(Buffer.from(expectedHash));
  });

  it("changing the vault address changes the V2 payload hash", () => {
    if (!hasV2) return;
    const params1 = {
      ...baseParams,
      vaultAddress: Keypair.random().publicKey(),
    };
    const params2 = {
      ...baseParams,
      vaultAddress: Keypair.random().publicKey(),
    };

    const { payloadParams: pp1 } = buildUnsignedAuthEntry(params1);
    const { payloadParams: pp2 } = buildUnsignedAuthEntry(params2);

    const hash1 = computeSorobanAuthPayloadHash(pp1);
    const hash2 = computeSorobanAuthPayloadHash(pp2);

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("changing the network passphrase changes the payload hash", () => {
    const params1 = { ...baseParams, networkPassphrase: Networks.TESTNET };
    const params2 = {
      ...baseParams,
      networkPassphrase: "Public Global Stellar Network ; September 2015",
    };

    const { payloadParams: pp1 } = buildUnsignedAuthEntry(params1);
    const { payloadParams: pp2 } = buildUnsignedAuthEntry(params2);

    const hash1 = computeSorobanAuthPayloadHash(pp1);
    const hash2 = computeSorobanAuthPayloadHash(pp2);

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("changing the nonce changes the payload hash", () => {
    const { payloadParams: pp1 } = buildUnsignedAuthEntry({
      ...baseParams,
      nonce: 1n,
    });
    const { payloadParams: pp2 } = buildUnsignedAuthEntry({
      ...baseParams,
      nonce: 2n,
    });

    const hash1 = computeSorobanAuthPayloadHash(pp1);
    const hash2 = computeSorobanAuthPayloadHash(pp2);

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("changing the expiration ledger changes the payload hash", () => {
    const { payloadParams: pp1 } = buildUnsignedAuthEntry({
      ...baseParams,
      signatureExpirationLedger: 1000,
    });
    const { payloadParams: pp2 } = buildUnsignedAuthEntry({
      ...baseParams,
      signatureExpirationLedger: 2000,
    });

    const hash1 = computeSorobanAuthPayloadHash(pp1);
    const hash2 = computeSorobanAuthPayloadHash(pp2);

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("unsigned builder and assembleHybridAuthEntry choose the same credential version", () => {
    const kp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();
    const vaultAddress = Keypair.random().publicKey();

    const { authEntry: unsignedEntry } = buildUnsignedAuthEntry({
      rootInvocation: invocation,
      vaultAddress,
      nonce: 10n,
      signatureExpirationLedger: 200,
      networkPassphrase: Networks.TESTNET,
    });

    const edSig = signAuthEntryWithEd25519({
      keypair: kp,
      networkPassphrase: Networks.TESTNET,
      nonce: 10n,
      signatureExpirationLedger: 200,
      invocation,
      address: vaultAddress,
    });

    const assembledEntry = assembleHybridAuthEntry({
      rootInvocation: invocation,
      vaultAddress,
      nonce: 10n,
      signatureExpirationLedger: 200,
      signatures: [edSig],
    });

    const unsignedCreds = xdr.SorobanAuthorizationEntry.fromXDR(
      unsignedEntry.toXDR(),
    ).credentials;
    const assembledCreds = xdr.SorobanAuthorizationEntry.fromXDR(
      assembledEntry.toXDR(),
    ).credentials;

    expect(unsignedCreds.type).toBe(assembledCreds.type);
  });

  it("V1 calls without an address still produce the correct legacy payload", () => {
    const invocation = makeDummyInvocation();
    const v1Params = {
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
    };
    const v1Hash = computeSorobanAuthPayloadHash(v1Params);

    expect(v1Hash.length).toBe(32);

    const v1HashAgain = computeSorobanAuthPayloadHash(v1Params);
    expect(Buffer.from(v1Hash)).toEqual(Buffer.from(v1HashAgain));

    const v2Hash = computeSorobanAuthPayloadHash({
      ...v1Params,
      address: Keypair.random().publicKey(),
    });
    expect(Buffer.from(v1Hash)).not.toEqual(Buffer.from(v2Hash));
  });

  it("rejects empty network passphrase", () => {
    expect(() =>
      buildUnsignedAuthEntry({ ...baseParams, networkPassphrase: "" }),
    ).toThrow(/networkPassphrase is required/);
  });

  it("rejects whitespace-only network passphrase", () => {
    expect(() =>
      buildUnsignedAuthEntry({ ...baseParams, networkPassphrase: "   " }),
    ).toThrow(/networkPassphrase is required/);
  });
});

describe("computeSorobanAuthPayloadHash empty-address edge case", () => {
  it("rejects an explicitly supplied empty address instead of falling back to V1", () => {
    expect(() =>
      computeSorobanAuthPayloadHash({
        networkPassphrase: Networks.TESTNET,
        nonce: 1n,
        signatureExpirationLedger: 100,
        invocation: makeDummyInvocation(),
        address: "",
      }),
    ).toThrow();
  });

  it("empty address does not silently produce a V1 hash", () => {
    const invocation = makeDummyInvocation();

    let emptyAddrHash: Uint8Array | null = null;
    try {
      emptyAddrHash = computeSorobanAuthPayloadHash({
        networkPassphrase: Networks.TESTNET,
        nonce: 1n,
        signatureExpirationLedger: 100,
        invocation,
        address: "",
      });
    } catch {
      // expected — empty address must not produce any hash
    }

    expect(emptyAddrHash).toBeNull();

    const v1Hash = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
    });
    expect(v1Hash.length).toBe(32);
  });

  it("valid address still produces the correct V2 address-bound hash", () => {
    if (!hasV2) return;
    const invocation = makeDummyInvocation();
    const addr = Keypair.random().publicKey();

    const v2Hash = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
      address: addr,
    });

    expect(v2Hash.length).toBe(32);

    const v1Hash = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
    });
    expect(Buffer.from(v2Hash)).not.toEqual(Buffer.from(v1Hash));
  });

  it("omitted address produces the correct V1 hash", () => {
    const invocation = makeDummyInvocation();
    const params = {
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash(params);
    const hash2 = computeSorobanAuthPayloadHash(params);
    expect(hash1.length).toBe(32);
    expect(Buffer.from(hash1)).toEqual(Buffer.from(hash2));
  });
});

describe("computeSorobanAuthPayloadHash V2 downgrade prevention", () => {
  it("fails clearly when address is provided but V2 preimage is unavailable", () => {
    const original =
      xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress;

    try {
      // Temporarily remove V2 support
      (
        xdr.HashIdPreimage as Record<string, unknown>
      ).envelopeTypeSorobanAuthorizationWithAddress = undefined;

      expect(() =>
        computeSorobanAuthPayloadHash({
          networkPassphrase: Networks.TESTNET,
          nonce: 1n,
          signatureExpirationLedger: 100,
          invocation: makeDummyInvocation(),
          address: Keypair.random().publicKey(),
        }),
      ).toThrow(/V2 address-bound authorization preimage is not supported/);
    } finally {
      (
        xdr.HashIdPreimage as Record<string, unknown>
      ).envelopeTypeSorobanAuthorizationWithAddress = original;
    }
  });

  it("V1 still works when V2 preimage is unavailable (no address)", () => {
    const original =
      xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress;

    try {
      (
        xdr.HashIdPreimage as Record<string, unknown>
      ).envelopeTypeSorobanAuthorizationWithAddress = undefined;

      const result = computeSorobanAuthPayloadHash({
        networkPassphrase: Networks.TESTNET,
        nonce: 1n,
        signatureExpirationLedger: 100,
        invocation: makeDummyInvocation(),
      });
      expect(result.length).toBe(32);
    } finally {
      (
        xdr.HashIdPreimage as Record<string, unknown>
      ).envelopeTypeSorobanAuthorizationWithAddress = original;
    }
  });
});

describe("Ed25519 signing with V2 unsigned entry payload", () => {
  it("signs the returned V2 payload and verifies against independently computed hash", () => {
    const kp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();
    const vaultAddress = Keypair.random().publicKey();

    const { authEntry, payloadParams } = buildUnsignedAuthEntry({
      rootInvocation: invocation,
      vaultAddress,
      nonce: 77n,
      signatureExpirationLedger: 300,
      networkPassphrase: Networks.TESTNET,
    });

    const payloadHash = computeSorobanAuthPayloadHash(payloadParams);
    const sig = signAuthEntryWithEd25519({
      keypair: kp,
      networkPassphrase: Networks.TESTNET,
      nonce: 77n,
      signatureExpirationLedger: 300,
      invocation,
      address: vaultAddress,
    });

    expect(verifyEd25519(sig.signerId, payloadHash, sig.sigData)).toBe(true);

    const sdkPreimage = buildAuthorizationEntryPreimage(
      authEntry,
      300,
      Networks.TESTNET,
    );
    const independentHash = hash(sdkPreimage.toXDR());
    expect(verifyEd25519(sig.signerId, independentHash, sig.sigData)).toBe(
      true,
    );
  });
});

describe("ML-DSA signing with V2 unsigned entry payload", () => {
  it("signs the returned V2 payload and verifies against independently computed hash", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const invocation = makeDummyInvocation();
    const vaultAddress = Keypair.random().publicKey();

    const { authEntry, payloadParams } = buildUnsignedAuthEntry({
      rootInvocation: invocation,
      vaultAddress,
      nonce: 88n,
      signatureExpirationLedger: 400,
      networkPassphrase: Networks.TESTNET,
    });

    const payloadHash = computeSorobanAuthPayloadHash(payloadParams);
    const sig = signAuthEntryWithMlDsa({
      level: "ML-DSA-65",
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
      networkPassphrase: Networks.TESTNET,
      nonce: 88n,
      signatureExpirationLedger: 400,
      invocation,
      address: vaultAddress,
    });

    const decoded = decodeMlDsaSignatureData(sig.sigData);
    expect(
      verifyMlDsa("ML-DSA-65", kp.publicKey, payloadHash, decoded.signature),
    ).toBe(true);

    const sdkPreimage = buildAuthorizationEntryPreimage(
      authEntry,
      400,
      Networks.TESTNET,
    );
    const independentHash = hash(sdkPreimage.toXDR());
    expect(
      verifyMlDsa(
        "ML-DSA-65",
        kp.publicKey,
        independentHash,
        decoded.signature,
      ),
    ).toBe(true);
  });
});
