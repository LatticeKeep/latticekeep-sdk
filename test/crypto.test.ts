import { describe, it, expect } from "vitest";
import {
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
  MLDSA44_PK_LENGTH,
  MLDSA44_SIG_LENGTH,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  MLDSA87_PK_LENGTH,
  MLDSA87_SIG_LENGTH,
  DEFAULT_VERIFIER_CONTEXT,
} from "../src/index.js";
import type { MlDsaLevel } from "../src/index.js";

describe("ML-DSA keygen", () => {
  it.each([
    ["ML-DSA-44", MLDSA44_PK_LENGTH, 2560],
    ["ML-DSA-65", MLDSA65_PK_LENGTH, 4032],
    ["ML-DSA-87", MLDSA87_PK_LENGTH, 4896],
  ] as const)(
    "generates %s keypair with correct lengths",
    (level, pkLen, skLen) => {
      const kp = generateMlDsaKeypair(level);
      expect(kp.level).toBe(level);
      expect(kp.publicKey.length).toBe(pkLen);
      expect(kp.secretKey.length).toBe(skLen);
      expect(kp.publicKeyHash.length).toBe(32);
    },
  );

  it("deterministic keygen with seed", () => {
    const seed = new Uint8Array(32).fill(0x42);
    const kp1 = generateMlDsaKeypair("ML-DSA-44", seed);
    const kp2 = generateMlDsaKeypair("ML-DSA-44", seed);
    expect(Buffer.from(kp1.publicKey)).toEqual(Buffer.from(kp2.publicKey));
    expect(Buffer.from(kp1.secretKey)).toEqual(Buffer.from(kp2.secretKey));
  });

  it("publicKeyHash is sha256 of publicKey", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const hash = computeMlDsaKeyHash(kp.publicKey);
    expect(Buffer.from(hash)).toEqual(Buffer.from(kp.publicKeyHash));
  });
});

describe("ML-DSA sign and verify", () => {
  it.each(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const)(
    "roundtrip %s sign/verify",
    (level) => {
      const kp = generateMlDsaKeypair(level);
      const msg = new Uint8Array(32).fill(0xab);
      const sig = signMlDsa(level, kp.secretKey, msg);
      expect(verifyMlDsa(level, kp.publicKey, msg, sig)).toBe(true);
    },
  );

  it("deterministic signing produces same signature", () => {
    const kp = generateMlDsaKeypair("ML-DSA-44", new Uint8Array(32).fill(1));
    const msg = new Uint8Array(32).fill(0xcd);
    const sig1 = signMlDsa("ML-DSA-44", kp.secretKey, msg, {
      deterministic: true,
    });
    const sig2 = signMlDsa("ML-DSA-44", kp.secretKey, msg, {
      deterministic: true,
    });
    expect(Buffer.from(sig1)).toEqual(Buffer.from(sig2));
  });

  it("hedged signing produces different signatures", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const msg = new Uint8Array(32).fill(0xef);
    const sig1 = signMlDsa("ML-DSA-65", kp.secretKey, msg);
    const sig2 = signMlDsa("ML-DSA-65", kp.secretKey, msg);
    expect(Buffer.from(sig1)).not.toEqual(Buffer.from(sig2));
  });

  it("custom context works", () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const msg = new Uint8Array(32).fill(0x11);
    const sig = signMlDsa("ML-DSA-44", kp.secretKey, msg, {
      context: "nido-mldsa-v1",
    });
    expect(
      verifyMlDsa("ML-DSA-44", kp.publicKey, msg, sig, {
        context: "nido-mldsa-v1",
      }),
    ).toBe(true);
    expect(
      verifyMlDsa("ML-DSA-44", kp.publicKey, msg, sig, {
        context: DEFAULT_VERIFIER_CONTEXT,
      }),
    ).toBe(false);
  });

  it("tampered signature fails verification", () => {
    const kp = generateMlDsaKeypair("ML-DSA-87");
    const msg = new Uint8Array(32).fill(0x22);
    const sig = signMlDsa("ML-DSA-87", kp.secretKey, msg);
    const tampered = new Uint8Array(sig);
    tampered[0] ^= 0xff;
    expect(verifyMlDsa("ML-DSA-87", kp.publicKey, msg, tampered)).toBe(false);
  });

  it("wrong secret key length throws", () => {
    expect(() =>
      signMlDsa("ML-DSA-44", new Uint8Array(32), new Uint8Array(32)),
    ).toThrow("secret key must be 2560 bytes");
  });
});

describe("ML-DSA signature lengths", () => {
  it.each([
    ["ML-DSA-44", MLDSA44_SIG_LENGTH],
    ["ML-DSA-65", MLDSA65_SIG_LENGTH],
    ["ML-DSA-87", MLDSA87_SIG_LENGTH],
  ] as const)("%s produces %d-byte signatures", (level, expectedLen) => {
    const kp = generateMlDsaKeypair(level);
    const sig = signMlDsa(level, kp.secretKey, new Uint8Array(32));
    expect(sig.length).toBe(expectedLen);
  });
});

describe("inferMlDsaLevel", () => {
  it("infers from public key length", () => {
    expect(inferMlDsaLevel(1312)).toBe("ML-DSA-44");
    expect(inferMlDsaLevel(1952)).toBe("ML-DSA-65");
    expect(inferMlDsaLevel(2592)).toBe("ML-DSA-87");
  });

  it("validates signature length when provided", () => {
    expect(inferMlDsaLevel(1312, 2420)).toBe("ML-DSA-44");
    expect(() => inferMlDsaLevel(1312, 3309)).toThrow();
  });

  it("throws on unknown length", () => {
    expect(() => inferMlDsaLevel(999)).toThrow();
  });
});

describe("Ed25519 helpers", () => {
  it("generates keypair", () => {
    const kp = generateEd25519Keypair();
    expect(kp.rawPublicKey().length).toBe(32);
    expect(kp.publicKey()).toMatch(/^G/);
  });

  it("roundtrip from secret", () => {
    const kp = generateEd25519Keypair();
    const kp2 = ed25519FromSecret(kp.secret());
    expect(kp2.publicKey()).toBe(kp.publicKey());
  });

  it("extracts 32-byte raw public key", () => {
    const kp = generateEd25519Keypair();
    const raw = ed25519PublicKeyBytes(kp.publicKey());
    expect(raw.length).toBe(32);
    expect(Buffer.from(raw)).toEqual(Buffer.from(kp.rawPublicKey()));
  });

  it("sign and verify roundtrip", () => {
    const kp = generateEd25519Keypair();
    const payload = new Uint8Array(32).fill(0x99);
    const sig = signEd25519(kp, payload);
    expect(sig.length).toBe(64);
    expect(verifyEd25519(kp.rawPublicKey(), payload, sig)).toBe(true);
  });

  it("tampered signature fails", () => {
    const kp = generateEd25519Keypair();
    const payload = new Uint8Array(32).fill(0x88);
    const sig = signEd25519(kp, payload);
    const tampered = new Uint8Array(sig);
    tampered[0] ^= 0xff;
    expect(verifyEd25519(kp.rawPublicKey(), payload, tampered)).toBe(false);
  });

  it("wrong payload length throws on sign", () => {
    const kp = generateEd25519Keypair();
    expect(() => signEd25519(kp, new Uint8Array(31))).toThrow();
  });
});
