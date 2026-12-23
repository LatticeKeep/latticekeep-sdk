export const SDK_VERSION = "0.1.0";

export const TESTNET_RPC_URL = "https://soroban-testnet.stellar.org";
export const TESTNET_NETWORK_PASSPHRASE =
  "Test SDF Network ; September 2015";
export const TESTNET_FRIENDBOT_URL = "https://friendbot.stellar.org";

export const DEFAULT_VERIFIER_CONTEXT = "latticekeep-mldsa-v1";
export const NIDO_VERIFIER_CONTEXT = "nido-mldsa-v1";

export const MLDSA44_PK_LENGTH = 1312;
export const MLDSA44_SIG_LENGTH = 2420;
export const MLDSA44_SK_LENGTH = 2560;

export const MLDSA65_PK_LENGTH = 1952;
export const MLDSA65_SIG_LENGTH = 3309;
export const MLDSA65_SK_LENGTH = 4032;

export const MLDSA87_PK_LENGTH = 2592;
export const MLDSA87_SIG_LENGTH = 4627;
export const MLDSA87_SK_LENGTH = 4896;

export const ED25519_PK_LENGTH = 32;
export const ED25519_SIG_LENGTH = 64;

export const KEYSTORE_KDF = "pbkdf2-sha256";
export const KEYSTORE_ITERATIONS = 600_000;
export const KEYSTORE_CIPHER = "aes-256-gcm";
export const KEYSTORE_SALT_LENGTH = 16;
export const KEYSTORE_IV_LENGTH = 12;
export const KEYSTORE_VERSION = 1;

export type MlDsaLevel = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

export const MLDSA_PK_LENGTHS: Record<MlDsaLevel, number> = {
  "ML-DSA-44": MLDSA44_PK_LENGTH,
  "ML-DSA-65": MLDSA65_PK_LENGTH,
  "ML-DSA-87": MLDSA87_PK_LENGTH,
};

export const MLDSA_SIG_LENGTHS: Record<MlDsaLevel, number> = {
  "ML-DSA-44": MLDSA44_SIG_LENGTH,
  "ML-DSA-65": MLDSA65_SIG_LENGTH,
  "ML-DSA-87": MLDSA87_SIG_LENGTH,
};

export const MLDSA_SK_LENGTHS: Record<MlDsaLevel, number> = {
  "ML-DSA-44": MLDSA44_SK_LENGTH,
  "ML-DSA-65": MLDSA65_SK_LENGTH,
  "ML-DSA-87": MLDSA87_SK_LENGTH,
};
