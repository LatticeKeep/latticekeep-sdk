import {
  rpc,
  xdr,
  TransactionBuilder,
  Operation,
  Address,
} from "@stellar/stellar-sdk";
import type { Account, Transaction } from "@stellar/stellar-sdk";
import { SimulationError } from "../errors.js";
import { parseContractError } from "../errors.js";
import type { SimulationMetrics, SignerSignatureInput } from "../types.js";
import {
  createDummyHybridSignatures,
  assembleHybridAuthEntry,
} from "../auth/hybrid-signer.js";
import type { DummySignerDescriptor } from "../auth/hybrid-signer.js";
import { decodeMlDsaSignatureData } from "../xdr/index.js";
import { ED25519_SIG_LENGTH } from "../constants.js";

export interface SimulateHybridTransactionParams {
  server: rpc.Server;
  networkPassphrase: string;
  sourceAccount: Account;
  vaultAddress: string;
  operation: xdr.Operation;
  signerDescriptors: DummySignerDescriptor[];
  signatures?: SignerSignatureInput[];
  signatureExpirationLedger?: number;
  fee?: string;
  /**
   * Controls how the second-pass simulation runs.
   *
   * - `"auto"` (default): inspects the supplied signatures. If they are
   *   the exact all-zero placeholders produced by `createDummyHybridSignatures`,
   *   uses recording mode (custom `__check_auth` is skipped). Otherwise uses
   *   enforcing mode (custom authorization is verified).
   * - `"record"`: always uses recording mode regardless of signature content.
   * - `"enforce"`: always uses enforcing mode. Rejects recognized placeholder
   *   signatures or missing signatures with a clear error.
   */
  authMode?: "auto" | "record" | "enforce";
}

export interface SimulationResult {
  transaction: Transaction;
  metrics: SimulationMetrics;
  authEntries: xdr.SorobanAuthorizationEntry[];
  /** True when the second-pass simulation ran in enforcing mode with real signatures. */
  authChecksEnforced: boolean;
}

function extractMetrics(
  simResponse: rpc.Api.SimulateTransactionSuccessResponse,
  assembledTx: Transaction,
): SimulationMetrics {
  let cpuInstructions = 0;
  let readBytes = 0;
  let writeBytes = 0;
  let minResourceFeeStroops = BigInt(simResponse.minResourceFee ?? "0");

  const txData = simResponse.transactionData;
  if (txData) {
    const asBuildable = txData as unknown as {
      build?(): xdr.SorobanTransactionData;
    };
    const dataXdr =
      typeof asBuildable.build === "function"
        ? asBuildable.build()
        : (txData as unknown as xdr.SorobanTransactionData);

    const raw = dataXdr.toXdrObject() as {
      resources: {
        instructions: number;
        diskReadBytes: number;
        writeBytes: number;
      };
      resourceFee: string | number | bigint;
    };

    cpuInstructions = raw.resources.instructions;
    readBytes = raw.resources.diskReadBytes;
    writeBytes = raw.resources.writeBytes;

    if (raw.resourceFee !== undefined) {
      minResourceFeeStroops = BigInt(raw.resourceFee);
    }
  }

  const envelopeBytes = assembledTx.toEnvelope().toXDR().length;

  return {
    cpuInstructions,
    readBytes,
    writeBytes,
    estimatedFeeStroops: BigInt(simResponse.minResourceFee ?? "0"),
    minResourceFeeStroops,
    envelopeBytes,
    events: simResponse.events ?? [],
    parsedError: undefined,
  };
}

function parseSimulationError(
  simResponse: rpc.Api.SimulateTransactionErrorResponse,
): SimulationError {
  const errorMsg = simResponse.error ?? "Unknown simulation error";

  const contractCodeMatch = /Error\(Contract, #(\d+)\)/.exec(errorMsg);
  if (contractCodeMatch?.[1]) {
    const code = parseInt(contractCodeMatch[1], 10);
    const info = parseContractError(code);
    return new SimulationError(
      `Simulation failed: ${info?.name ?? `error ${code}`} — ${errorMsg}`,
      code,
      info?.name,
    );
  }

  return new SimulationError(`Simulation failed: ${errorMsg}`);
}

function isAddressCredentials(creds: xdr.SorobanCredentials): boolean {
  return (
    creds.type === "sorobanCredentialsAddress" ||
    creds.type === "sorobanCredentialsAddressV2"
  );
}

function getAddressCreds(creds: unknown): {
  address: xdr.ScAddress;
  nonce: bigint;
} | null {
  const c = creds as Record<string, unknown>;

  if (typeof (c as { address?: () => unknown }).address === "function") {
    const v1 = (c as { address(): Record<string, unknown> }).address();
    const addr =
      typeof v1.address === "function"
        ? (v1 as { address(): xdr.ScAddress }).address()
        : (v1.address as xdr.ScAddress);
    const nonceVal =
      typeof v1.nonce === "function"
        ? (v1 as { nonce(): bigint | xdr.Int64 }).nonce()
        : v1.nonce;
    const nonce =
      typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  if (typeof (c as { addressV2?: () => unknown }).addressV2 === "function") {
    const v2 = (c as { addressV2(): Record<string, unknown> }).addressV2();
    const addr =
      typeof v2.address === "function"
        ? (v2 as { address(): xdr.ScAddress }).address()
        : (v2.address as xdr.ScAddress);
    const nonceVal =
      typeof v2.nonce === "function"
        ? (v2 as { nonce(): bigint | xdr.Int64 }).nonce()
        : v2.nonce;
    const nonce =
      typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  const v1Prop = (c as Record<string, Record<string, unknown>>).address;
  const v2Prop = (c as Record<string, Record<string, unknown>>).addressV2;
  const addrCreds = v2Prop ?? v1Prop;
  if (addrCreds && addrCreds.address !== undefined) {
    const addr = addrCreds.address as xdr.ScAddress;
    const nonceVal = addrCreds.nonce;
    const nonce =
      typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  return null;
}

function isPlaceholderSigData(sigData: Uint8Array): boolean {
  if (sigData.length === ED25519_SIG_LENGTH) {
    return sigData.every((b) => b === 0);
  }
  try {
    const decoded = decodeMlDsaSignatureData(sigData);
    return (
      decoded.publicKey.every((b) => b === 0) &&
      decoded.signature.every((b) => b === 0)
    );
  } catch {
    return false;
  }
}

function arePlaceholderSignatures(sigs: SignerSignatureInput[]): boolean {
  return sigs.length > 0 && sigs.every((s) => isPlaceholderSigData(s.sigData));
}

function extractHostFunction(operation: xdr.Operation): xdr.HostFunction {
  const parsed = Operation.fromXDRObject(operation);
  if (parsed.type !== "invokeHostFunction") {
    throw new SimulationError("Operation is not invokeHostFunction");
  }
  return (parsed as { func: xdr.HostFunction }).func;
}

export async function simulateHybridTransaction(
  params: SimulateHybridTransactionParams,
): Promise<SimulationResult> {
  const {
    server,
    networkPassphrase,
    sourceAccount,
    vaultAddress,
    operation,
    signerDescriptors,
    signatures,
    fee = "10000000",
    authMode = "auto",
  } = params;

  // --- Pass 1: Record authorization requirements ---
  const builder = new TransactionBuilder(sourceAccount, {
    fee,
    networkPassphrase,
  });
  builder.addOperation(operation);
  builder.setTimeout(300);
  const baseTx = builder.build();

  const pass1Response = await server.simulateTransaction(
    baseTx,
    undefined,
    "record",
  );

  if (rpc.Api.isSimulationError(pass1Response)) {
    throw parseSimulationError(pass1Response);
  }

  if (!rpc.Api.isSimulationSuccess(pass1Response)) {
    throw new SimulationError("Simulation returned unexpected response type");
  }

  const latestLedger = await server.getLatestLedger();
  const sigExpLedger =
    params.signatureExpirationLedger ?? latestLedger.sequence + 100;

  // --- Construct hybrid authorization entries ---
  const effectiveSigs =
    signatures ?? createDummyHybridSignatures(signerDescriptors);
  const isPlaceholder = arePlaceholderSignatures(effectiveSigs);

  if (authMode === "enforce" && isPlaceholder) {
    throw new SimulationError(
      "Enforcing mode requires real signatures. " +
        "The supplied signatures are recognized as placeholders from createDummyHybridSignatures().",
    );
  }

  if (authMode === "enforce" && effectiveSigs.length === 0) {
    throw new SimulationError(
      "Enforcing mode requires real signatures but none were supplied.",
    );
  }

  const hasRealSigs = effectiveSigs.length > 0 && !isPlaceholder;
  const useEnforcing =
    authMode === "enforce" || (authMode === "auto" && hasRealSigs);

  const authEntries: xdr.SorobanAuthorizationEntry[] = [];
  const resultAuth = pass1Response.result?.auth ?? [];
  let foundVaultAuth = false;

  for (const authXdr of resultAuth) {
    let entry: xdr.SorobanAuthorizationEntry;
    if (typeof authXdr === "string") {
      entry = xdr.SorobanAuthorizationEntry.fromXDR(authXdr, "base64");
    } else {
      entry = authXdr;
    }

    const creds = entry.credentials;

    if (!isAddressCredentials(creds)) {
      authEntries.push(entry);
      continue;
    }

    const addrCredsAccessor = getAddressCreds(creds);
    if (!addrCredsAccessor) {
      authEntries.push(entry);
      continue;
    }

    const entryAddress = Address.fromScAddress(addrCredsAccessor.address);
    if (entryAddress.toString() !== vaultAddress) {
      authEntries.push(entry);
      continue;
    }

    foundVaultAuth = true;
    const nonce = addrCredsAccessor.nonce;

    const hybridEntry = assembleHybridAuthEntry({
      rootInvocation: entry.rootInvocation,
      vaultAddress,
      nonce,
      signatureExpirationLedger: sigExpLedger,
      signatures: effectiveSigs,
    });

    authEntries.push(hybridEntry);
  }

  if (!foundVaultAuth) {
    throw new SimulationError(
      "Pass-1 simulation did not return an address-credential authorization entry " +
        `matching vault ${vaultAddress}. Cannot construct hybrid authorization.`,
    );
  }

  // --- Build the second-pass transaction ---
  const hostFunction = extractHostFunction(operation);

  if (useEnforcing) {
    // Real-signature enforcing mode: include auth entries in the operation
    const pass2Op = Operation.invokeHostFunction({
      func: hostFunction,
      auth: authEntries,
    });

    const pass2Builder = TransactionBuilder.cloneFrom(baseTx, { fee });
    pass2Builder.clearOperations();
    pass2Builder.addOperation(pass2Op);

    const sorobanData = pass1Response.transactionData;
    if (sorobanData) {
      const asBuildable = sorobanData as unknown as {
        build?(): xdr.SorobanTransactionData;
      };
      const dataXdr =
        typeof asBuildable.build === "function"
          ? asBuildable.build()
          : (sorobanData as unknown as xdr.SorobanTransactionData);
      pass2Builder.setSorobanData(dataXdr);
    }

    const pass2Tx = pass2Builder.build();

    const pass2Response = await server.simulateTransaction(
      pass2Tx,
      undefined,
      "enforce",
    );

    if (rpc.Api.isSimulationError(pass2Response)) {
      throw parseSimulationError(pass2Response);
    }

    if (!rpc.Api.isSimulationSuccess(pass2Response)) {
      throw new SimulationError(
        "Pass-2 enforcing simulation returned unexpected response type",
      );
    }

    const assembledBuilder = rpc.assembleTransaction(pass2Tx, pass2Response);
    const assembledTx = assembledBuilder.build();
    const metrics = extractMetrics(pass2Response, assembledTx);

    return {
      transaction: assembledTx,
      metrics,
      authEntries,
      authChecksEnforced: true,
    };
  } else {
    // Placeholder/recording mode: simulate without pre-supplied auth entries
    // Recording mode and pre-supplied auth are incompatible
    const pass2Builder = TransactionBuilder.cloneFrom(baseTx, { fee });
    pass2Builder.clearOperations();
    pass2Builder.addOperation(
      Operation.invokeHostFunction({
        func: hostFunction,
        auth: [],
      }),
    );

    const sorobanData = pass1Response.transactionData;
    if (sorobanData) {
      const asBuildable = sorobanData as unknown as {
        build?(): xdr.SorobanTransactionData;
      };
      const dataXdr =
        typeof asBuildable.build === "function"
          ? asBuildable.build()
          : (sorobanData as unknown as xdr.SorobanTransactionData);
      pass2Builder.setSorobanData(dataXdr);
    }

    const pass2Tx = pass2Builder.build();

    const pass2Response = await server.simulateTransaction(
      pass2Tx,
      undefined,
      "record",
    );

    if (rpc.Api.isSimulationError(pass2Response)) {
      throw parseSimulationError(pass2Response);
    }

    if (!rpc.Api.isSimulationSuccess(pass2Response)) {
      throw new SimulationError(
        "Pass-2 recording simulation returned unexpected response type",
      );
    }

    const assembledBuilder = rpc.assembleTransaction(pass2Tx, pass2Response);
    const assembledTx = assembledBuilder.build();
    const metrics = extractMetrics(pass2Response, assembledTx);

    // Return the recorded auth entries from pass 2
    const recordedAuth: xdr.SorobanAuthorizationEntry[] = [];
    for (const authXdr of pass2Response.result?.auth ?? []) {
      if (typeof authXdr === "string") {
        recordedAuth.push(
          xdr.SorobanAuthorizationEntry.fromXDR(authXdr, "base64"),
        );
      } else {
        recordedAuth.push(authXdr);
      }
    }

    return {
      transaction: assembledTx,
      metrics,
      authEntries: recordedAuth,
      authChecksEnforced: false,
    };
  }
}
