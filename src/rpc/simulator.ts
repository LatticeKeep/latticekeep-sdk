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
): creds is xdr.SorobanCredentialsAddress {
  return creds.type === "sorobanCredentialsAddress";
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

    const addrCreds = creds.address;
    const entryAddress = Address.fromScAddress(addrCreds.address);
    if (entryAddress.toString() !== vaultAddress) {
      authEntries.push(entry);
      continue;
    }

    const nonceVal = addrCreds.nonce;
    const nonce =
      typeof nonceVal === "bigint"
        ? nonceVal
        : BigInt(String(nonceVal));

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
  const pass2Tx = builder2.build();

  const sorobanData = pass1Response.transactionData;
  if (sorobanData) {
    (pass2Tx as unknown as { setSorobanData(d: unknown): void }).setSorobanData(sorobanData);
  }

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
