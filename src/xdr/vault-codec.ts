import { xdr, Address, nativeToScVal } from "@stellar/stellar-sdk";
import { DuplicateSignerError, XdrCodecError } from "../errors.js";
import { SignerKind, SignerRole } from "../types.js";
import type { ProposalStatus } from "../types.js";
import type {
  InitialSigner,
  SignerRecord,
  HybridRequiredConfig,
  PostQuantumOnlyConfig,
  AuthMode,
  GuardianConfig,
  AssetPolicy,
  InitialAssetPolicy,
  SpendWindowState,
  VaultConfig,
  ProposalAction,
  ProposalRecord,
  RecoveryRecord,
  SignerSignatureInput,
} from "../types.js";
import {
  scvSymbol,
  scvBytes,
  scvU32,
  scvI128,
  scvU64,
  scvBool,
  scvMap,
  nativeMap,
  nativeVec,
} from "./verifier-codec.js";

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function asNumber(val: unknown): number {
  if (typeof val === "number") return val;
  if (typeof val === "bigint") return Number(val);
  throw new XdrCodecError(`Expected number, got ${typeof val}`);
}

function asBigInt(val: unknown): bigint {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") return BigInt(val);
  throw new XdrCodecError(`Expected bigint, got ${typeof val}`);
}

function asBytes(val: unknown): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (val instanceof Buffer) return Uint8Array.from(val);
  throw new XdrCodecError(`Expected Uint8Array, got ${typeof val}`);
}

function asString(val: unknown): string {
  if (typeof val === "string") return val;
  throw new XdrCodecError(`Expected string, got ${typeof val}`);
}

function asBoolean(val: unknown): boolean {
  if (typeof val === "boolean") return val;
  throw new XdrCodecError(`Expected boolean, got ${typeof val}`);
}

export function encodeSignerKind(kind: SignerKind): xdr.ScVal {
  return scvU32(kind);
}

export function decodeSignerKind(val: number): SignerKind {
  if (!(val in SignerKind))
    throw new XdrCodecError(`Invalid SignerKind: ${val}`);
  return val as SignerKind;
}

export function encodeSignerRole(role: SignerRole): xdr.ScVal {
  return scvU32(role);
}

export function decodeSignerRole(val: number): SignerRole {
  if (!(val in SignerRole))
    throw new XdrCodecError(`Invalid SignerRole: ${val}`);
  return val as SignerRole;
}

export function encodeInitialSigner(signer: InitialSigner): xdr.ScVal {
  if (signer.id.length !== 32) {
    throw new XdrCodecError("InitialSigner.id must be 32 bytes");
  }
  return scvMap([
    ["id", scvBytes(signer.id)],
    ["kind", encodeSignerKind(signer.kind)],
    ["role", encodeSignerRole(signer.role)],
  ]);
}

export function decodeInitialSigner(val: xdr.ScVal): InitialSigner {
  const native = nativeMap(val);
  return {
    id: asBytes(native["id"]),
    kind: decodeSignerKind(asNumber(native["kind"])),
    role: decodeSignerRole(asNumber(native["role"])),
  };
}

export function encodeSignerRecord(record: SignerRecord): xdr.ScVal {
  return scvMap([
    ["added_ledger", scvU32(record.addedLedger)],
    ["id", scvBytes(record.id)],
    ["kind", encodeSignerKind(record.kind)],
    ["role", encodeSignerRole(record.role)],
  ]);
}

export function decodeSignerRecord(val: xdr.ScVal): SignerRecord {
  const native = nativeMap(val);
  return {
    addedLedger: asNumber(native["added_ledger"]),
    id: asBytes(native["id"]),
    kind: decodeSignerKind(asNumber(native["kind"])),
    role: decodeSignerRole(asNumber(native["role"])),
  };
}

export function encodeHybridRequiredConfig(
  config: HybridRequiredConfig,
): xdr.ScVal {
  return scvMap([
    ["min_ed25519", scvU32(config.minEd25519)],
    ["min_mldsa", scvU32(config.minMldsa)],
  ]);
}

export function decodeHybridRequiredConfig(
  native: Record<string, unknown>,
): HybridRequiredConfig {
  return {
    minEd25519: asNumber(native["min_ed25519"]),
    minMldsa: asNumber(native["min_mldsa"]),
  };
}

export function encodePostQuantumOnlyConfig(
  config: PostQuantumOnlyConfig,
): xdr.ScVal {
  return scvMap([["min_mldsa", scvU32(config.minMldsa)]]);
}

export function decodePostQuantumOnlyConfig(
  native: Record<string, unknown>,
): PostQuantumOnlyConfig {
  return {
    minMldsa: asNumber(native["min_mldsa"]),
  };
}

export function encodeAuthMode(mode: AuthMode): xdr.ScVal {
  if (mode.tag === "HybridRequired") {
    return xdr.ScVal.scvVec([
      scvSymbol("HybridRequired"),
      encodeHybridRequiredConfig(mode.config),
    ]);
  }
  return xdr.ScVal.scvVec([
    scvSymbol("PostQuantumOnly"),
    encodePostQuantumOnlyConfig(mode.config),
  ]);
}

export function decodeAuthMode(val: xdr.ScVal): AuthMode {
  const vec = nativeVec(val);
  if (vec.length < 2) throw new XdrCodecError("Invalid AuthMode vec");
  const tag = asString(vec[0]);
  const payload = vec[1] as Record<string, unknown>;
  if (tag === "HybridRequired") {
    return {
      tag: "HybridRequired",
      config: decodeHybridRequiredConfig(payload),
    };
  }
  if (tag === "PostQuantumOnly") {
    return {
      tag: "PostQuantumOnly",
      config: decodePostQuantumOnlyConfig(payload),
    };
  }
  throw new XdrCodecError(`Unknown AuthMode tag: ${tag}`);
}

export function encodeGuardianConfig(config: GuardianConfig): xdr.ScVal {
  return scvMap([
    ["delay_ledgers", scvU32(config.delayLedgers)],
    ["enabled", scvBool(config.enabled)],
    ["threshold", scvU32(config.threshold)],
  ]);
}

export function decodeGuardianConfig(val: xdr.ScVal): GuardianConfig {
  const native = nativeMap(val);
  return {
    delayLedgers: asNumber(native["delay_ledgers"]),
    enabled: asBoolean(native["enabled"]),
    threshold: asNumber(native["threshold"]),
  };
}

export function encodeAssetPolicy(policy: AssetPolicy): xdr.ScVal {
  return scvMap([
    ["allowlist_enabled", scvBool(policy.allowlistEnabled)],
    ["limit", scvI128(policy.limit)],
    ["window_ledgers", scvU32(policy.windowLedgers)],
  ]);
}

export function decodeAssetPolicy(val: xdr.ScVal): AssetPolicy {
  const native = nativeMap(val);
  return {
    allowlistEnabled: asBoolean(native["allowlist_enabled"]),
    limit: asBigInt(native["limit"]),
    windowLedgers: asNumber(native["window_ledgers"]),
  };
}

export function encodeInitialAssetPolicy(
  policy: InitialAssetPolicy,
): xdr.ScVal {
  return scvMap([
    [
      "allowlist",
      xdr.ScVal.scvVec(policy.allowlist.map((a) => new Address(a).toScVal())),
    ],
    ["asset", new Address(policy.asset).toScVal()],
    ["policy", encodeAssetPolicy(policy.policy)],
  ]);
}

export function encodeSpendWindowState(state: SpendWindowState): xdr.ScVal {
  return scvMap([
    ["spent", scvI128(state.spent)],
    ["window_id", scvU64(state.windowId)],
  ]);
}

export function decodeSpendWindowState(val: xdr.ScVal): SpendWindowState {
  const native = nativeMap(val);
  return {
    spent: asBigInt(native["spent"]),
    windowId: asBigInt(native["window_id"]),
  };
}

export function encodeProposalAction(action: ProposalAction): xdr.ScVal {
  switch (action.tag) {
    case "AddSigner":
      return xdr.ScVal.scvVec([
        scvSymbol("AddSigner"),
        encodeInitialSigner(action.signer),
      ]);
    case "RemoveSigner":
      return xdr.ScVal.scvVec([
        scvSymbol("RemoveSigner"),
        scvBytes(action.signerId),
      ]);
    case "UpdateAuthMode":
      return xdr.ScVal.scvVec([
        scvSymbol("UpdateAuthMode"),
        encodeAuthMode(action.authMode),
      ]);
    case "SetAssetPolicy":
      return xdr.ScVal.scvVec([
        scvSymbol("SetAssetPolicy"),
        new Address(action.asset).toScVal(),
        encodeAssetPolicy(action.policy),
      ]);
    case "RemoveAssetPolicy":
      return xdr.ScVal.scvVec([
        scvSymbol("RemoveAssetPolicy"),
        new Address(action.asset).toScVal(),
      ]);
    case "SetAllowlist":
      return xdr.ScVal.scvVec([
        scvSymbol("SetAllowlist"),
        new Address(action.asset).toScVal(),
        new Address(action.destination).toScVal(),
        scvBool(action.allowed),
      ]);
    case "UpdateTimelockConfig":
      return xdr.ScVal.scvVec([
        scvSymbol("UpdateTimelockConfig"),
        scvU32(action.timelockLedgers),
        scvU32(action.proposalGraceLedgers),
      ]);
    case "UpdateGuardianConfig":
      return xdr.ScVal.scvVec([
        scvSymbol("UpdateGuardianConfig"),
        encodeGuardianConfig(action.config),
      ]);
  }
}

function decodeProposalAction(vec: unknown[]): ProposalAction {
  if (vec.length < 2) throw new XdrCodecError("Invalid ProposalAction");
  const tag = asString(vec[0]);
  switch (tag) {
    case "AddSigner":
      return {
        tag: "AddSigner",
        signer: decodeInitialSignerNative(vec[1] as Record<string, unknown>),
      };
    case "RemoveSigner":
      return { tag: "RemoveSigner", signerId: asBytes(vec[1]) };
    case "UpdateAuthMode": {
      const modeVec = vec[1] as unknown[];
      return { tag: "UpdateAuthMode", authMode: decodeAuthModeNative(modeVec) };
    }
    case "SetAssetPolicy":
      return {
        tag: "SetAssetPolicy",
        asset: asString(vec[1]),
        policy: decodeAssetPolicyNative(vec[2] as Record<string, unknown>),
      };
    case "RemoveAssetPolicy":
      return { tag: "RemoveAssetPolicy", asset: asString(vec[1]) };
    case "SetAllowlist":
      return {
        tag: "SetAllowlist",
        asset: asString(vec[1]),
        destination: asString(vec[2]),
        allowed: asBoolean(vec[3]),
      };
    case "UpdateTimelockConfig":
      return {
        tag: "UpdateTimelockConfig",
        timelockLedgers: asNumber(vec[1]),
        proposalGraceLedgers: asNumber(vec[2]),
      };
    case "UpdateGuardianConfig":
      return {
        tag: "UpdateGuardianConfig",
        config: decodeGuardianConfigNative(vec[1] as Record<string, unknown>),
      };
    default:
      throw new XdrCodecError(`Unknown ProposalAction tag: ${tag}`);
  }
}

function decodeInitialSignerNative(
  native: Record<string, unknown>,
): InitialSigner {
  return {
    id: asBytes(native["id"]),
    kind: decodeSignerKind(asNumber(native["kind"])),
    role: decodeSignerRole(asNumber(native["role"])),
  };
}

function decodeAuthModeNative(vec: unknown[]): AuthMode {
  if (vec.length < 2) throw new XdrCodecError("Invalid AuthMode");
  const tag = asString(vec[0]);
  const payload = vec[1] as Record<string, unknown>;
  if (tag === "HybridRequired") {
    return {
      tag: "HybridRequired",
      config: decodeHybridRequiredConfig(payload),
    };
  }
  if (tag === "PostQuantumOnly") {
    return {
      tag: "PostQuantumOnly",
      config: decodePostQuantumOnlyConfig(payload),
    };
  }
  throw new XdrCodecError(`Unknown AuthMode tag: ${tag}`);
}

function decodeGuardianConfigNative(
  native: Record<string, unknown>,
): GuardianConfig {
  return {
    delayLedgers: asNumber(native["delay_ledgers"]),
    enabled: asBoolean(native["enabled"]),
    threshold: asNumber(native["threshold"]),
  };
}

function decodeAssetPolicyNative(native: Record<string, unknown>): AssetPolicy {
  return {
    allowlistEnabled: asBoolean(native["allowlist_enabled"]),
    limit: asBigInt(native["limit"]),
    windowLedgers: asNumber(native["window_ledgers"]),
  };
}

export function encodeSignerSignature(sig: SignerSignatureInput): xdr.ScVal {
  return scvMap([
    ["sig_data", scvBytes(sig.sigData)],
    ["signer_id", scvBytes(sig.signerId)],
  ]);
}

export function encodeHybridSignatures(
  signatures: SignerSignatureInput[],
): xdr.ScVal {
  const sorted = [...signatures].sort((a, b) =>
    compareBytes(a.signerId, b.signerId),
  );

  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const curr = sorted[i]!;
    if (compareBytes(prev.signerId, curr.signerId) === 0) {
      throw new DuplicateSignerError(toHex(curr.signerId));
    }
  }

  return xdr.ScVal.scvVec(sorted.map(encodeSignerSignature));
}

export function decodeVaultConfig(val: xdr.ScVal): VaultConfig {
  const native = nativeMap(val);
  const authModeVec = native["auth_mode"] as unknown[];
  return {
    authMode: decodeAuthModeNative(authModeVec),
    guardianConfig: decodeGuardianConfigNative(
      native["guardian_config"] as Record<string, unknown>,
    ),
    nextProposalId: asBigInt(native["next_proposal_id"]),
    nextRecoveryId: asBigInt(native["next_recovery_id"]),
    proposalGraceLedgers: asNumber(native["proposal_grace_ledgers"]),
    timelockLedgers: asNumber(native["timelock_ledgers"]),
    verifier: asString(native["verifier"]),
  };
}

export function decodeProposalRecord(val: xdr.ScVal): ProposalRecord {
  const native = nativeMap(val);
  const statusNum = asNumber(native["status"]);
  return {
    action: decodeProposalAction(native["action"] as unknown[]),
    executeAfterLedger: asNumber(native["execute_after_ledger"]),
    expiresAtLedger: asNumber(native["expires_at_ledger"]),
    id: asBigInt(native["id"]),
    proposedLedger: asNumber(native["proposed_ledger"]),
    status: statusNum as ProposalStatus,
  };
}

export function decodeRecoveryRecord(val: xdr.ScVal): RecoveryRecord {
  const native = nativeMap(val);
  const statusNum = asNumber(native["status"]);
  const ownersArr = native["new_owners"] as unknown[];
  return {
    executeAfterLedger: asNumber(native["execute_after_ledger"]),
    expiresAtLedger: asNumber(native["expires_at_ledger"]),
    id: asBigInt(native["id"]),
    newAuthMode: decodeAuthModeNative(native["new_auth_mode"] as unknown[]),
    newOwners: ownersArr.map((o) =>
      decodeInitialSignerNative(o as Record<string, unknown>),
    ),
    proposedLedger: asNumber(native["proposed_ledger"]),
    status: statusNum as ProposalStatus,
  };
}

export interface VaultConstructorParams {
  verifier: string;
  initialSigners: InitialSigner[];
  authMode: AuthMode;
  timelockLedgers: number;
  proposalGraceLedgers: number;
  guardianConfig: GuardianConfig;
  initialPolicies: InitialAssetPolicy[];
}

export function encodeVaultConstructorArgs(
  params: VaultConstructorParams,
): xdr.ScVal[] {
  return [
    new Address(params.verifier).toScVal(),
    xdr.ScVal.scvVec(params.initialSigners.map(encodeInitialSigner)),
    encodeAuthMode(params.authMode),
    nativeToScVal(params.timelockLedgers, { type: "u32" }),
    nativeToScVal(params.proposalGraceLedgers, { type: "u32" }),
    encodeGuardianConfig(params.guardianConfig),
    xdr.ScVal.scvVec(params.initialPolicies.map(encodeInitialAssetPolicy)),
  ];
}
