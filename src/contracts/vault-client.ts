import {
  Contract,
  TransactionBuilder,
  rpc,
  xdr,
  scValToNative,
  Address,
  nativeToScVal,
} from "@stellar/stellar-sdk";
import type { Account } from "@stellar/stellar-sdk";
import { RpcError } from "../errors.js";
import type {
  VaultConfig,
  SignerRecord,
  InitialSigner,
  AssetPolicy,
  SpendWindowState,
  ProposalRecord,
  ProposalAction,
  RecoveryRecord,
  AuthMode,
} from "../types.js";
import {
  decodeVaultConfig,
  decodeSignerRecord,
  decodeAssetPolicy,
  decodeSpendWindowState,
  decodeProposalRecord,
  decodeRecoveryRecord,
  encodeProposalAction,
  encodeInitialSigner,
  encodeAuthMode,
} from "../xdr/vault-codec.js";
import { scvBytes, scvU64 } from "../xdr/verifier-codec.js";

export interface HybridVaultClientOptions {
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
    throw new RpcError(`Vault query ${method} failed: ${sim.error}`);
  }

  if (!rpc.Api.isSimulationSuccess(sim)) {
    throw new RpcError(`Vault query ${method} returned unexpected response`);
  }

  const result = sim.result;
  if (!result?.retval) {
    throw new RpcError(`Vault query ${method} returned no result`);
  }

  return result.retval;
}

export class HybridVaultClient {
  readonly contractId: string;
  readonly server: rpc.Server;
  readonly networkPassphrase: string;
  private readonly contract: Contract;

  constructor(options: HybridVaultClientOptions) {
    this.contractId = options.contractId;
    this.server = options.server;
    this.networkPassphrase = options.networkPassphrase;
    this.contract = new Contract(options.contractId);
  }

  async getConfig(sourceAccount: Account): Promise<VaultConfig> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_config",
    );
    return decodeVaultConfig(retval);
  }

  async getSigner(
    sourceAccount: Account,
    signerId: Uint8Array,
  ): Promise<SignerRecord> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_signer",
      [scvBytes(signerId)],
    );
    return decodeSignerRecord(retval);
  }

  async listSigners(sourceAccount: Account): Promise<SignerRecord[]> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "list_signers",
    );
    const native = scValToNative(retval) as unknown;
    if (!Array.isArray(native))
      throw new RpcError("list_signers returned non-array");
    return native.map((entry) => {
      const rec = entry as Record<string, unknown>;
      return {
        addedLedger: Number(rec["added_ledger"]),
        id:
          rec["id"] instanceof Uint8Array
            ? rec["id"]
            : Uint8Array.from(rec["id"] as Buffer),
        kind: Number(rec["kind"]),
        role: Number(rec["role"]),
      } as SignerRecord;
    });
  }

  async getAssetPolicy(
    sourceAccount: Account,
    asset: string,
  ): Promise<AssetPolicy> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_asset_policy",
      [new Address(asset).toScVal()],
    );
    return decodeAssetPolicy(retval);
  }

  async isAllowlisted(
    sourceAccount: Account,
    asset: string,
    destination: string,
  ): Promise<boolean> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "is_allowlisted",
      [new Address(asset).toScVal(), new Address(destination).toScVal()],
    );
    return scValToNative(retval) as boolean;
  }

  async getSpendUsage(
    sourceAccount: Account,
    asset: string,
  ): Promise<SpendWindowState> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_spend_usage",
      [new Address(asset).toScVal()],
    );
    return decodeSpendWindowState(retval);
  }

  async getProposal(
    sourceAccount: Account,
    proposalId: bigint,
  ): Promise<ProposalRecord> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_proposal",
      [scvU64(proposalId)],
    );
    return decodeProposalRecord(retval);
  }

  async getRecovery(
    sourceAccount: Account,
    recoveryId: bigint,
  ): Promise<RecoveryRecord> {
    const retval = await queryReadOnly(
      this.contract,
      this.server,
      this.networkPassphrase,
      sourceAccount,
      "get_recovery",
      [scvU64(recoveryId)],
    );
    return decodeRecoveryRecord(retval);
  }

  buildTransferOperation(
    destination: string,
    asset: string,
    amount: bigint,
  ): xdr.Operation {
    const tokenContract = new Contract(asset);
    return tokenContract.call(
      "transfer",
      new Address(this.contractId).toScVal(),
      new Address(destination).toScVal(),
      nativeToScVal(amount, { type: "i128" }),
    );
  }

  buildProposeActionOperation(action: ProposalAction): xdr.Operation {
    return this.contract.call("propose_action", encodeProposalAction(action));
  }

  buildExecuteProposalOperation(proposalId: bigint): xdr.Operation {
    return this.contract.call("execute_proposal", scvU64(proposalId));
  }

  buildCancelProposalOperation(proposalId: bigint): xdr.Operation {
    return this.contract.call("cancel_proposal", scvU64(proposalId));
  }

  buildProposeRecoveryOperation(
    newOwners: InitialSigner[],
    newAuthMode: AuthMode,
  ): xdr.Operation {
    const ownersVec = xdr.ScVal.scvVec(newOwners.map(encodeInitialSigner));
    return this.contract.call(
      "propose_recovery",
      ownersVec,
      encodeAuthMode(newAuthMode),
    );
  }

  buildVetoRecoveryOperation(recoveryId: bigint): xdr.Operation {
    return this.contract.call("veto_recovery", scvU64(recoveryId));
  }

  buildExecuteRecoveryOperation(recoveryId: bigint): xdr.Operation {
    return this.contract.call("execute_recovery", scvU64(recoveryId));
  }
}
