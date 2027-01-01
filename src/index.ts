export {
  SDK_VERSION,
  TESTNET_RPC_URL,
  TESTNET_NETWORK_PASSPHRASE,
  TESTNET_FRIENDBOT_URL,
  DEFAULT_VERIFIER_CONTEXT,
  NIDO_VERIFIER_CONTEXT,
  MLDSA44_PK_LENGTH,
  MLDSA44_SIG_LENGTH,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  MLDSA87_PK_LENGTH,
  MLDSA87_SIG_LENGTH,
  MLDSA_PK_LENGTHS,
  MLDSA_SIG_LENGTHS,
  ED25519_PK_LENGTH,
  ED25519_SIG_LENGTH,
  KEYSTORE_VERSION,
} from "./constants.js";
export type { MlDsaLevel } from "./constants.js";

export {
  LatticeKeepError,
  MlDsaCryptoError,
  KeystoreError,
  XdrCodecError,
  DuplicateSignerError,
  SimulationError,
  RpcError,
  WalletError,
  MainnetRefusedError,
  LatticeKeepContractError,
  CONTRACT_ERRORS,
  parseContractError,
} from "./errors.js";
export type { ContractErrorInfo } from "./errors.js";

export {
  SignerKind,
  SignerRole,
  ProposalStatus,
} from "./types.js";
export {
  generateMlDsaKeypair,
  computeMlDsaKeyHash,
  inferMlDsaLevel,
  signMlDsa,
  verifyMlDsa,
  generateEd25519Keypair,
  ed25519FromSecret,
  ed25519PublicKeyBytes,
  signEd25519,
  verifyEd25519,
  encryptMlDsaKeystore,
  decryptMlDsaKeystore,
} from "./crypto/index.js";
export type { MlDsaSignOptions } from "./crypto/index.js";

export {
  encodeMlDsaSignatureData,
  decodeMlDsaSignatureData,
  buildExternalVerifierPayload,
  encodeSignerKind,
  encodeSignerRole,
  encodeInitialSigner,
  decodeInitialSigner,
  encodeSignerRecord,
  decodeSignerRecord,
  encodeAuthMode,
  decodeAuthMode,
  encodeGuardianConfig,
  decodeGuardianConfig,
  encodeAssetPolicy,
  decodeAssetPolicy,
  encodeInitialAssetPolicy,
  encodeProposalAction,
  encodeHybridSignatures,
  encodeSignerSignature,
  decodeVaultConfig,
  decodeProposalRecord,
  decodeRecoveryRecord,
  decodeSpendWindowState,
  encodeVaultConstructorArgs,
} from "./xdr/index.js";
export type { ExternalVerifierPayload, VaultConstructorParams } from "./xdr/index.js";

export {
  computeSorobanAuthPayloadHash,
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
  createDummyHybridSignatures,
  buildUnsignedAuthEntry,
} from "./auth/index.js";
export type {
  SorobanAuthPayloadParams,
  Ed25519SignAuthParams,
  MlDsaSignAuthParams,
  AssembleHybridAuthEntryParams,
  BuildUnsignedAuthEntryParams,
  DummySignerDescriptor,
} from "./auth/index.js";

export {
  createRpcServer,
  getNetworkPassphrase,
  fundTestnetAccount,
  simulateHybridTransaction,
} from "./rpc/index.js";
export type {
  LatticeKeepRpcOptions,
  FundbotResult,
  SimulateHybridTransactionParams,
  SimulationResult,
} from "./rpc/index.js";

export {
  MlDsaVerifierClient,
  resolveVerifierContext,
  HybridVaultClient,
} from "./contracts/index.js";
export type {
  MlDsaVerifierClientOptions,
  HybridVaultClientOptions,
} from "./contracts/index.js";

export { KeypairWalletAdapter } from "./wallets/index.js";
export { FreighterWalletAdapter } from "./wallets/index.js";
export type { Ed25519WalletAdapter } from "./wallets/index.js";

export type {
  MlDsaKeypair,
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
  MlDsaSignatureData,
  EncryptedKeystore,
  SimulationMetrics,
} from "./types.js";
