import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  computeMlDsaKeyHash,
  verifyMlDsa,
  inferMlDsaLevel,
} from "../src/index.js";
import type { MlDsaLevel } from "../src/index.js";

function fromHex(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

interface TestVector {
  level: MlDsaLevel;
  context: string;
  message: string;
  public_key_hex: string;
  public_key_hash_hex: string;
  signature_hex: string;
  valid: boolean;
  description: string;
}

interface TestVectorsFile {
  schema_version: string;
  vectors: TestVector[];
}

const vectorsPath = resolve(
  import.meta.dirname ?? ".",
  "vectors",
  "mldsa-test-vectors.json",
);
const vectorsFile = JSON.parse(
  readFileSync(vectorsPath, "utf8"),
) as TestVectorsFile;

describe("ML-DSA test vector parity with latticekeep-contracts", () => {
  it("vectors file has expected schema version", () => {
    expect(vectorsFile.schema_version).toBe("1.0.0");
  });

  it("vectors file has 12 vectors", () => {
    expect(vectorsFile.vectors.length).toBe(12);
  });

  for (const vector of vectorsFile.vectors) {
    describe(vector.description, () => {
      const publicKey = fromHex(vector.public_key_hex);
      const signature = fromHex(vector.signature_hex);
      const message = new TextEncoder().encode(vector.message);
      const context = vector.context;

      it("public key hash matches byte-for-byte", () => {
        const computedHash = computeMlDsaKeyHash(publicKey);
        expect(toHex(computedHash)).toBe(vector.public_key_hash_hex);
      });

      it("infers correct ML-DSA level from public key length", () => {
        expect(inferMlDsaLevel(publicKey.length)).toBe(vector.level);
      });

      if (vector.valid) {
        it("valid signature verifies successfully", () => {
          const result = verifyMlDsa(
            vector.level,
            publicKey,
            message,
            signature,
            { context },
          );
          expect(result).toBe(true);
        });
      } else {
        it("tampered signature fails verification", () => {
          const result = verifyMlDsa(
            vector.level,
            publicKey,
            message,
            signature,
            { context },
          );
          expect(result).toBe(false);
        });
      }
    });
  }
});
