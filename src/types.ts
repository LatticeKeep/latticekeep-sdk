import type { MlDsaLevel } from "./constants.js";

export interface MlDsaKeypair {
  level: MlDsaLevel;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHash: Uint8Array;
}

export enum SignerKind {
  Ed25519 = 0,
  MlDsa44 = 1,
  MlDsa65 = 2,
  MlDsa87 = 3,
}

export enum SignerRole {
  Owner = 0,
  Guardian = 1,
}

export enum ProposalStatus {
  Pending = 0,
  Executed = 1,
  Cancelled = 2,
}

export interface InitialSigner {
  id: Uint8Array;
  kind: SignerKind;
  role: SignerRole;
}

export interface SignerRecord {
  addedLedger: number;
  id: Uint8Array;
  kind: SignerKind;
  role: SignerRole;
}

export interface HybridRequiredConfig {
  minEd25519: number;
  minMldsa: number;
}

export interface PostQuantumOnlyConfig {
  minMldsa: number;
}

export type AuthMode =
  | { tag: "HybridRequired"; config: HybridRequiredConfig }
  | { tag: "PostQuantumOnly"; config: PostQuantumOnlyConfig };

export interface GuardianConfig {
  delayLedgers: number;
  enabled: boolean;
  threshold: number;
}

export interface AssetPolicy {
  allowlistEnabled: boolean;
  limit: bigint;
  windowLedgers: number;
}

export interface InitialAssetPolicy {
  allowlist: string[];
  asset: string;
  policy: AssetPolicy;
}

export interface SpendWindowState {
  spent: bigint;
  windowId: bigint;
}

export interface VaultConfig {
  authMode: AuthMode;
  guardianConfig: GuardianConfig;
  nextProposalId: bigint;
  nextRecoveryId: bigint;
  proposalGraceLedgers: number;
  timelockLedgers: number;
  verifier: string;
}

export type ProposalAction =
  | { tag: "AddSigner"; signer: InitialSigner }
  | { tag: "RemoveSigner"; signerId: Uint8Array }
  | { tag: "UpdateAuthMode"; authMode: AuthMode }
  | { tag: "SetAssetPolicy"; asset: string; policy: AssetPolicy }
  | { tag: "RemoveAssetPolicy"; asset: string }
  | { tag: "SetAllowlist"; asset: string; destination: string; allowed: boolean }
  | { tag: "UpdateTimelockConfig"; timelockLedgers: number; proposalGraceLedgers: number }
  | { tag: "UpdateGuardianConfig"; config: GuardianConfig };

export interface ProposalRecord {
  action: ProposalAction;
  executeAfterLedger: number;
  expiresAtLedger: number;
  id: bigint;
  proposedLedger: number;
  status: ProposalStatus;
}

export interface RecoveryRecord {
  executeAfterLedger: number;
  expiresAtLedger: number;
  id: bigint;
  newAuthMode: AuthMode;
  newOwners: InitialSigner[];
  proposedLedger: number;
  status: ProposalStatus;
}

export interface SignerSignatureInput {
  signerId: Uint8Array;
  sigData: Uint8Array;
}

export interface MlDsaSignatureData {
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export interface EncryptedKeystore {
  version: number;
  level: MlDsaLevel;
  publicKeyHash: string;
  kdf: string;
  iterations: number;
  salt: string;
  iv: string;
  cipher: string;
  ciphertext: string;
  tag: string;
  metadata?: Record<string, string>;
}

export interface SimulationMetrics {
  cpuInstructions: number;
  readBytes: number;
  writeBytes: number;
  estimatedFeeStroops: bigint;
  minResourceFeeStroops: bigint;
  envelopeBytes: number;
  events: unknown[];
  parsedError: string | undefined;
}
