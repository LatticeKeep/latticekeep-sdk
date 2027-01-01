import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha256";
import type { MlDsaLevel } from "../constants.js";
import {
  DEFAULT_VERIFIER_CONTEXT,
  MLDSA_PK_LENGTHS,
  MLDSA_SIG_LENGTHS,
  MLDSA_SK_LENGTHS,
} from "../constants.js";
import { MlDsaCryptoError } from "../errors.js";
import type { MlDsaKeypair } from "../types.js";

const ALGORITHMS = {
  "ML-DSA-44": ml_dsa44,
  "ML-DSA-65": ml_dsa65,
  "ML-DSA-87": ml_dsa87,
} as const;

export function computeMlDsaKeyHash(publicKey: Uint8Array): Uint8Array {
  return sha256(publicKey);
}

export function inferMlDsaLevel(
  publicKeyLength: number,
  signatureLength?: number,
): MlDsaLevel {
  for (const level of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
    if (MLDSA_PK_LENGTHS[level] === publicKeyLength) {
      if (
        signatureLength !== undefined &&
        MLDSA_SIG_LENGTHS[level] !== signatureLength
      ) {
        continue;
      }
      return level;
    }
  }
  throw new MlDsaCryptoError(
    `Cannot infer ML-DSA level from public key length ${publicKeyLength}` +
      (signatureLength !== undefined
        ? ` and signature length ${signatureLength}`
        : ""),
  );
}

export function generateMlDsaKeypair(
  level: MlDsaLevel,
  seed?: Uint8Array,
): MlDsaKeypair {
  const algo = ALGORITHMS[level];
  const kp = seed ? algo.keygen(seed) : algo.keygen();
  return {
    level,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyHash: computeMlDsaKeyHash(kp.publicKey),
  };
}

export interface MlDsaSignOptions {
  context?: Uint8Array | string;
  deterministic?: boolean;
}

export function signMlDsa(
  level: MlDsaLevel,
  secretKey: Uint8Array,
  message: Uint8Array,
  options?: MlDsaSignOptions,
): Uint8Array {
  const algo = ALGORITHMS[level];
  const expectedSkLen = MLDSA_SK_LENGTHS[level];
  if (secretKey.length !== expectedSkLen) {
    throw new MlDsaCryptoError(
      `${level} secret key must be ${expectedSkLen} bytes, got ${secretKey.length}`,
    );
  }

  const contextBytes =
    typeof options?.context === "string"
      ? new TextEncoder().encode(options.context)
      : (options?.context ??
        new TextEncoder().encode(DEFAULT_VERIFIER_CONTEXT));

  const signOpts: { context: Uint8Array; extraEntropy?: false } = {
    context: contextBytes,
  };
  if (options?.deterministic) {
    signOpts.extraEntropy = false;
  }

  return algo.sign(message, secretKey, signOpts);
}

export function verifyMlDsa(
  level: MlDsaLevel,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options?: { context?: Uint8Array | string },
): boolean {
  const algo = ALGORITHMS[level];
  const expectedPkLen = MLDSA_PK_LENGTHS[level];
  if (publicKey.length !== expectedPkLen) {
    throw new MlDsaCryptoError(
      `${level} public key must be ${expectedPkLen} bytes, got ${publicKey.length}`,
    );
  }

  const contextBytes =
    typeof options?.context === "string"
      ? new TextEncoder().encode(options.context)
      : (options?.context ??
        new TextEncoder().encode(DEFAULT_VERIFIER_CONTEXT));

  try {
    return algo.verify(signature, message, publicKey, {
      context: contextBytes,
    });
  } catch {
    return false;
  }
}
