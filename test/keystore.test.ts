import { describe, it, expect } from "vitest";
import {
  generateMlDsaKeypair,
  encryptMlDsaKeystore,
  decryptMlDsaKeystore,
  KEYSTORE_VERSION,
} from "../src/index.js";

describe("ML-DSA keystore encryption/decryption", () => {
  it("roundtrip encrypt and decrypt ML-DSA-44", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const password = "test-password-44";
    const keystore = await encryptMlDsaKeystore(kp, password);

    expect(keystore.version).toBe(KEYSTORE_VERSION);
    expect(keystore.level).toBe("ML-DSA-44");
    expect(keystore.kdf).toBe("pbkdf2-sha256");
    expect(keystore.cipher).toBe("aes-256-gcm");
    expect(keystore.iterations).toBe(600_000);
    expect(keystore.salt.length).toBe(32);
    expect(keystore.iv.length).toBe(24);

    const decrypted = await decryptMlDsaKeystore(keystore, password);
    expect(decrypted.level).toBe("ML-DSA-44");
    expect(Buffer.from(decrypted.publicKey)).toEqual(
      Buffer.from(kp.publicKey),
    );
    expect(Buffer.from(decrypted.secretKey)).toEqual(
      Buffer.from(kp.secretKey),
    );
    expect(Buffer.from(decrypted.publicKeyHash)).toEqual(
      Buffer.from(kp.publicKeyHash),
    );
  });

  it("roundtrip ML-DSA-65", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const password = "password-65";
    const ks = await encryptMlDsaKeystore(kp, password);
    const dec = await decryptMlDsaKeystore(ks, password);
    expect(Buffer.from(dec.publicKey)).toEqual(Buffer.from(kp.publicKey));
    expect(Buffer.from(dec.secretKey)).toEqual(Buffer.from(kp.secretKey));
  });

  it("roundtrip ML-DSA-87", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-87");
    const password = "password-87";
    const ks = await encryptMlDsaKeystore(kp, password);
    const dec = await decryptMlDsaKeystore(ks, password);
    expect(Buffer.from(dec.publicKey)).toEqual(Buffer.from(kp.publicKey));
    expect(Buffer.from(dec.secretKey)).toEqual(Buffer.from(kp.secretKey));
  });

  it("wrong password throws KeystoreError", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const ks = await encryptMlDsaKeystore(kp, "correct");
    await expect(decryptMlDsaKeystore(ks, "wrong")).rejects.toThrow(
      "wrong password or tampered",
    );
  });

  it("empty password throws", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    await expect(encryptMlDsaKeystore(kp, "")).rejects.toThrow(
      "Password must not be empty",
    );
  });

  it("stores optional metadata", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const ks = await encryptMlDsaKeystore(kp, "test", {
      label: "my-key",
    });
    expect(ks.metadata).toEqual({ label: "my-key" });
  });

  it("tampered ciphertext throws", async () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const ks = await encryptMlDsaKeystore(kp, "test");
    const tampered = { ...ks, ciphertext: "00" + ks.ciphertext.slice(2) };
    await expect(decryptMlDsaKeystore(tampered, "test")).rejects.toThrow();
  });
});
