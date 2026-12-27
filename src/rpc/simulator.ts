import {
  rpc,
  xdr,
  TransactionBuilder,
  Address,
} from "@stellar/stellar-sdk";
import type { Account, Transaction } from "@stellar/stellar-sdk";
import { SimulationError } from "../errors.js";
import { parseContractError } from "../errors.js";
import type { SimulationMetrics, SignerSignatureInput } from "../types.js";
import { createDummyHybridSignatures, assembleHybridAuthEntry } from "../auth/hybrid-signer.js";
import type { DummySignerDescriptor } from "../auth/hybrid-signer.js";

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
}

export interface SimulationResult {
  transaction: Transaction;
  metrics: SimulationMetrics;
  authEntries: xdr.SorobanAuthorizationEntry[];
}

function extractMetrics(
  simResponse: rpc.Api.SimulateTransactionSuccessResponse,
): SimulationMetrics {
  return {
    cpuInstructions: 0,
    readBytes: 0,
    writeBytes: 0,
    estimatedFeeStroops: BigInt(simResponse.minResourceFee ?? "0"),
    minResourceFeeStroops: BigInt(simResponse.minResourceFee ?? "0"),
    envelopeBytes: 0,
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

function isAddressCredentials(
  creds: xdr.SorobanCredentials,
): boolean {
  return creds.type === "sorobanCredentialsAddress" ||
    creds.type === "sorobanCredentialsAddressV2";
}

function getAddressCreds(creds: unknown): {
  address: xdr.ScAddress;
  nonce: bigint;
} | null {
  const c = creds as Record<string, unknown>;

  // Try V1 method accessor
  if (typeof (c as { address?: () => unknown }).address === "function") {
    const v1 = (c as { address(): Record<string, unknown> }).address();
    const addr = typeof v1.address === "function"
      ? (v1 as { address(): xdr.ScAddress }).address()
      : v1.address as xdr.ScAddress;
    const nonceVal = typeof v1.nonce === "function"
      ? (v1 as { nonce(): bigint | xdr.Int64 }).nonce()
      : v1.nonce;
    const nonce = typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  // Try V2 method accessor
  if (typeof (c as { addressV2?: () => unknown }).addressV2 === "function") {
    const v2 = (c as { addressV2(): Record<string, unknown> }).addressV2();
    const addr = typeof v2.address === "function"
      ? (v2 as { address(): xdr.ScAddress }).address()
      : v2.address as xdr.ScAddress;
    const nonceVal = typeof v2.nonce === "function"
      ? (v2 as { nonce(): bigint | xdr.Int64 }).nonce()
      : v2.nonce;
    const nonce = typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  // Try plain property access (parsed from RPC JSON)
  const v1Prop = (c as Record<string, Record<string, unknown>>).address;
  const v2Prop = (c as Record<string, Record<string, unknown>>).addressV2;
  const addrCreds = v2Prop ?? v1Prop;
  if (addrCreds && addrCreds.address !== undefined) {
    const addr = addrCreds.address as xdr.ScAddress;
    const nonceVal = addrCreds.nonce;
    const nonce = typeof nonceVal === "bigint" ? nonceVal : BigInt(String(nonceVal));
    return { address: addr, nonce };
  }

  return null;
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
  } = params;

  const builder = new TransactionBuilder(sourceAccount, {
    fee,
    networkPassphrase,
  });
  builder.addOperation(operation);
  builder.setTimeout(300);
  const baseTx = builder.build();

  const pass1Response = await server.simulateTransaction(baseTx);

  if (rpc.Api.isSimulationError(pass1Response)) {
    throw parseSimulationError(pass1Response);
  }

  if (!rpc.Api.isSimulationSuccess(pass1Response)) {
    throw new SimulationError("Simulation returned unexpected response type");
  }

  const latestLedger = await server.getLatestLedger();
  const sigExpLedger =
    params.signatureExpirationLedger ??
    latestLedger.sequence + 100;

  const authEntries: xdr.SorobanAuthorizationEntry[] = [];
  const resultAuth = pass1Response.result?.auth ?? [];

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

    const nonce = addrCredsAccessor.nonce;

    const dummySigs = signatures ?? createDummyHybridSignatures(signerDescriptors);

    const hybridEntry = assembleHybridAuthEntry({
      rootInvocation: entry.rootInvocation,
      vaultAddress,
      nonce,
      signatureExpirationLedger: sigExpLedger,
      signatures: dummySigs,
    });

    authEntries.push(hybridEntry);
  }

  const builder2 = new TransactionBuilder(sourceAccount, {
    fee,
    networkPassphrase,
  });
  builder2.addOperation(operation);
  builder2.setTimeout(300);
  const sorobanData = pass1Response.transactionData;
  if (sorobanData) {
    const asBuildable = sorobanData as unknown as { build?(): xdr.SorobanTransactionData };
    const dataXdr = typeof asBuildable.build === "function"
      ? asBuildable.build()
      : sorobanData as unknown as xdr.SorobanTransactionData;
    builder2.setSorobanData(dataXdr);
  }
  const pass2Tx = builder2.build();

  const pass2Response = await server.simulateTransaction(pass2Tx);

  if (rpc.Api.isSimulationError(pass2Response)) {
    throw parseSimulationError(pass2Response);
  }

  if (!rpc.Api.isSimulationSuccess(pass2Response)) {
    throw new SimulationError("Pass 2 simulation returned unexpected response type");
  }

  const assembledBuilder = rpc.assembleTransaction(pass2Tx, pass2Response);
  const assembledTx = assembledBuilder.build();
  const metrics = extractMetrics(pass2Response);
  metrics.envelopeBytes = assembledTx.toEnvelope().toXDR().length;

  return {
    transaction: assembledTx,
    metrics,
    authEntries,
  };
}
