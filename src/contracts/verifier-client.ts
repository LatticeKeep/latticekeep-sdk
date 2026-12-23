import {
  Contract,
  TransactionBuilder,
  rpc,
  xdr,
  scValToNative,
} from "@stellar/stellar-sdk";
import type { Account } from "@stellar/stellar-sdk";
import { RpcError } from "../errors.js";
import { scvBytes } from "../xdr/verifier-codec.js";

export interface MlDsaVerifierClientOptions {
  contractId: string;
  server: rpc.Server;
  networkPassphrase: string;
}

async function queryReadOnly(
  contract: Contract,
  server: rpc.Server,
  networkPassphrase: string,
  sourceAccount: Account,
  method: string,
  args: xdr.ScVal[] = [],
  fee = "100",
): Promise<xdr.ScVal> {
  const op = contract.call(method, ...args);
  const builder = new TransactionBuilder(sourceAccount, {
    fee,
    networkPassphrase,
  });
  builder.addOperation(op);
  builder.setTimeout(30);
  const tx = builder.build();

  const sim = await server.simulateTransaction(tx);

  if (rpc.Api.isSimulationError(sim)) {
    throw new RpcError(`Verifier query ${method} failed: ${sim.error}`);
  }

  if (!rpc.Api.isSimulationSuccess(sim)) {
    throw new RpcError(`Verifier query ${method} returned unexpected response`);
  }

  const result = sim.result;
  if (!result?.retval) {
    throw new RpcError(`Verifier query ${method} returned no result`);
  }

  return result.retval;
}

export class MlDsaVerifierClient {
  readonly contractId: string;
  readonly server: rpc.Server;
  readonly networkPassphrase: string;
  private readonly contract: Contract;

  constructor(options: MlDsaVerifierClientOptions) {
    this.contractId = options.contractId;
    this.server = options.server;
    this.networkPassphrase = options.networkPassphrase;
    this.contract = new Contract(options.contractId);
  }

  async getContext(sourceAccount: Account): Promise<Uint8Array> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "context",
    );
    const native = scValToNative(retval) as unknown;
    if (native instanceof Uint8Array) return native;
    if (native instanceof Buffer) return Uint8Array.from(native);
    throw new RpcError("Unexpected return type from context()");
  }

  async verify(
    sourceAccount: Account,
    signaturePayload: Uint8Array,
    keyData: Uint8Array,
    sigData: Uint8Array,
  ): Promise<boolean> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "verify",
      [scvBytes(signaturePayload), scvBytes(keyData), scvBytes(sigData)],
    );
    return scValToNative(retval) as boolean;
  }

  async canonicalizeKey(
    sourceAccount: Account,
    keyData: Uint8Array,
  ): Promise<Uint8Array> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "canonicalize_key",
      [scvBytes(keyData)],
    );
    const native = scValToNative(retval) as unknown;
    if (native instanceof Uint8Array) return native;
    if (native instanceof Buffer) return Uint8Array.from(native);
    throw new RpcError("Unexpected return type from canonicalize_key()");
  }

  async batchCanonicalizeKey(
    sourceAccount: Account,
    keyDataList: Uint8Array[],
  ): Promise<Uint8Array[]> {
    const vecArg = xdr.ScVal.scvVec(keyDataList.map(scvBytes));
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "batch_canonicalize_key",
      [vecArg],
    );
    const native = scValToNative(retval) as unknown[];
    return native.map((v) => {
      if (v instanceof Uint8Array) return v;
      if (v instanceof Buffer) return Uint8Array.from(v);
      throw new RpcError("Unexpected element in batch_canonicalize_key result");
    });
  }

  buildVerifyOperation(
    signaturePayload: Uint8Array,
    keyData: Uint8Array,
    sigData: Uint8Array,
  ): xdr.Operation {
    return this.contract.call(
      "verify",
      scvBytes(signaturePayload),
      scvBytes(keyData),
      scvBytes(sigData),
    );
  }
}

export async function resolveVerifierContext(
  server: rpc.Server,
  networkPassphrase: string,
  contractId: string,
  sourceAccount: Account,
): Promise<string> {
  const client = new MlDsaVerifierClient({
    contractId,
    server,
    networkPassphrase,
  });
  const contextBytes = await client.getContext(sourceAccount);
  return new TextDecoder().decode(contextBytes);
}
