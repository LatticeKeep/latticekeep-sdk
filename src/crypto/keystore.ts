import {
  KEYSTORE_CIPHER,
  KEYSTORE_ITERATIONS,
  KEYSTORE_IV_LENGTH,
  KEYSTORE_KDF,
  KEYSTORE_SALT_LENGTH,
  KEYSTORE_VERSION,
} from "../constants.js";
import { KeystoreError } from "../errors.js";
import type { EncryptedKeystore, MlDsaKeypair } from "../types.js";
import { computeMlDsaKeyHash } from "./mldsa.js";

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new KeystoreError("Invalid hex string length");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    const val = parseInt(hex.substring(i, i + 2), 16);
    if (Number.isNaN(val)) {
      throw new KeystoreError(`Invalid hex character at position ${i}`);
    }
    bytes[i / 2] = val;
  }
  return bytes;
}

async function deriveKey(
  password: string,
  salt: Uint8Array,
): Promise<Awaited<ReturnType<typeof globalThis.crypto.subtle.deriveKey>>> {
  const enc = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: KEYSTORE_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptMlDsaKeystore(
  keypair: MlDsaKeypair,
  password: string,
  metadata?: Record<string, string>,
): Promise<EncryptedKeystore> {
  if (!password) {
    throw new KeystoreError("Password must not be empty");
  }

  const salt = globalThis.crypto.getRandomValues(
    new Uint8Array(KEYSTORE_SALT_LENGTH),
  );
  const iv = globalThis.crypto.getRandomValues(
    new Uint8Array(KEYSTORE_IV_LENGTH),
  );

  const derivedKey = await deriveKey(password, salt);

  const plaintext = new Uint8Array(
    keypair.secretKey.length + keypair.publicKey.length,
  );
  plaintext.set(keypair.secretKey, 0);
  plaintext.set(keypair.publicKey, keypair.secretKey.length);

  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    derivedKey,
    plaintext,
  );

  const encryptedBytes = new Uint8Array(encrypted);
  const ciphertext = encryptedBytes.slice(0, encryptedBytes.length - 16);
  const tag = encryptedBytes.slice(encryptedBytes.length - 16);

  return {
    version: KEYSTORE_VERSION,
    level: keypair.level,
    publicKeyHash: toHex(keypair.publicKeyHash),
    kdf: KEYSTORE_KDF,
    iterations: KEYSTORE_ITERATIONS,
    salt: toHex(salt),
    iv: toHex(iv),
    cipher: KEYSTORE_CIPHER,
    ciphertext: toHex(ciphertext),
    tag: toHex(tag),
    ...(metadata ? { metadata } : {}),
  };
}

export async function decryptMlDsaKeystore(
  keystore: EncryptedKeystore,
  password: string,
): Promise<MlDsaKeypair> {
  if (keystore.version !== KEYSTORE_VERSION) {
    throw new KeystoreError(
      `Unsupported keystore version: ${keystore.version}`,
    );
  }
  if (keystore.kdf !== KEYSTORE_KDF) {
    throw new KeystoreError(`Unsupported KDF: ${keystore.kdf}`);
  }
  if (keystore.cipher !== KEYSTORE_CIPHER) {
    throw new KeystoreError(`Unsupported cipher: ${keystore.cipher}`);
  }

  const salt = fromHex(keystore.salt);
  const iv = fromHex(keystore.iv);
  const ciphertext = fromHex(keystore.ciphertext);
  const tag = fromHex(keystore.tag);

  const derivedKey = await deriveKey(password, salt);

  const encryptedWithTag = new Uint8Array(ciphertext.length + tag.length);
  encryptedWithTag.set(ciphertext, 0);
  encryptedWithTag.set(tag, ciphertext.length);

  let plaintext: ArrayBuffer;
  try {
    plaintext = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      derivedKey,
      encryptedWithTag,
    );
  } catch {
    throw new KeystoreError(
      "Decryption failed — wrong password or tampered ciphertext",
    );
  }

  const plaintextBytes = new Uint8Array(plaintext);
  const level = keystore.level;

  const { MLDSA_SK_LENGTHS, MLDSA_PK_LENGTHS } =
    await import("../constants.js");
  const expectedSkLen = MLDSA_SK_LENGTHS[level];
  const expectedPkLen = MLDSA_PK_LENGTHS[level];
  if (!expectedSkLen || !expectedPkLen) {
    throw new KeystoreError(`Unknown ML-DSA level: ${level}`);
  }

  if (plaintextBytes.length !== expectedSkLen + expectedPkLen) {
    throw new KeystoreError(
      `Decrypted data length mismatch: expected ${expectedSkLen + expectedPkLen}, got ${plaintextBytes.length}`,
    );
  }

  const secretKey = plaintextBytes.slice(0, expectedSkLen);
  const publicKey = plaintextBytes.slice(expectedSkLen);
  const publicKeyHash = computeMlDsaKeyHash(publicKey);

  if (toHex(publicKeyHash) !== keystore.publicKeyHash) {
    throw new KeystoreError(
      "Public key hash mismatch — keystore may be corrupted",
    );
  }

  return { level, publicKey, secretKey, publicKeyHash };
}
