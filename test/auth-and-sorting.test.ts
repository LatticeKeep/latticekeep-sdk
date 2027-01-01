import { describe, it, expect } from "vitest";
import { xdr, Keypair, Networks, Address } from "@stellar/stellar-sdk";
import {
  computeSorobanAuthPayloadHash,
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
  createDummyHybridSignatures,
  generateMlDsaKeypair,
  generateEd25519Keypair,
  verifyEd25519,
  verifyMlDsa,
  computeMlDsaKeyHash,
  decodeMlDsaSignatureData,
  SignerKind,
  DEFAULT_VERIFIER_CONTEXT,
  MLDSA44_SIG_LENGTH,
  MLDSA65_SIG_LENGTH,
  MLDSA87_SIG_LENGTH,
  ED25519_SIG_LENGTH,
} from "../src/index.js";
import type { SignerSignatureInput } from "../src/index.js";

function makeDummyInvocation(): xdr.SorobanAuthorizedInvocation {
  const contractFn = new xdr.InvokeContractArgs({
    contractAddress: Address.contract(Buffer.alloc(32, 0xab)).toScAddress(),
    functionName: "transfer",
    args: [],
  });

  return new xdr.SorobanAuthorizedInvocation({
    function:
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        contractFn,
      ),
    subInvocations: [],
  });
}

function getAddrCreds(creds: xdr.SorobanCredentials) {
  return creds.type === "sorobanCredentialsAddressV2"
    ? (creds as unknown as { addressV2: xdr.SorobanAddressCredentials })
        .addressV2
    : (creds as unknown as { address: xdr.SorobanAddressCredentials }).address;
}

describe("computeSorobanAuthPayloadHash", () => {
  it("produces deterministic 32-byte hash (V1, no address)", () => {
    const invocation = makeDummyInvocation();
    const params = {
      networkPassphrase: Networks.TESTNET,
      nonce: 12345n,
      signatureExpirationLedger: 1000,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash(params);
    const hash2 = computeSorobanAuthPayloadHash(params);

    expect(hash1.length).toBe(32);
    expect(Buffer.from(hash1)).toEqual(Buffer.from(hash2));
  });

  it("V2 (with address) produces deterministic 32-byte hash", () => {
    const invocation = makeDummyInvocation();
    const addr = Keypair.random().publicKey();
    const params = {
      networkPassphrase: Networks.TESTNET,
      nonce: 12345n,
      signatureExpirationLedger: 1000,
      invocation,
      address: addr,
    };

    const hash1 = computeSorobanAuthPayloadHash(params);
    const hash2 = computeSorobanAuthPayloadHash(params);

    expect(hash1.length).toBe(32);
    expect(Buffer.from(hash1)).toEqual(Buffer.from(hash2));
  });

  it("V1 and V2 produce different hashes for same params", () => {
    const invocation = makeDummyInvocation();
    const addr = Keypair.random().publicKey();
    const base = {
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 1000,
      invocation,
    };

    const v1Hash = computeSorobanAuthPayloadHash(base);
    const v2Hash = computeSorobanAuthPayloadHash({ ...base, address: addr });

    expect(Buffer.from(v1Hash)).not.toEqual(Buffer.from(v2Hash));
  });

  it("different addresses produce different V2 hashes", () => {
    const invocation = makeDummyInvocation();
    const base = {
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 1000,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash({
      ...base,
      address: Keypair.random().publicKey(),
    });
    const hash2 = computeSorobanAuthPayloadHash({
      ...base,
      address: Keypair.random().publicKey(),
    });

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("different nonces produce different hashes", () => {
    const invocation = makeDummyInvocation();
    const base = {
      networkPassphrase: Networks.TESTNET,
      signatureExpirationLedger: 1000,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash({ ...base, nonce: 1n });
    const hash2 = computeSorobanAuthPayloadHash({ ...base, nonce: 2n });

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("different networks produce different hashes", () => {
    const invocation = makeDummyInvocation();
    const base = {
      nonce: 1n,
      signatureExpirationLedger: 1000,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash({
      ...base,
      networkPassphrase: Networks.TESTNET,
    });
    const hash2 = computeSorobanAuthPayloadHash({
      ...base,
      networkPassphrase: "Public Global Stellar Network ; September 2015",
    });

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });

  it("different expiration ledgers produce different hashes", () => {
    const invocation = makeDummyInvocation();
    const base = {
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      invocation,
    };

    const hash1 = computeSorobanAuthPayloadHash({
      ...base,
      signatureExpirationLedger: 1000,
    });
    const hash2 = computeSorobanAuthPayloadHash({
      ...base,
      signatureExpirationLedger: 2000,
    });

    expect(Buffer.from(hash1)).not.toEqual(Buffer.from(hash2));
  });
});

describe("signAuthEntryWithEd25519", () => {
  it("produces valid Ed25519 signature over V1 auth payload", () => {
    const kp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();

    const result = signAuthEntryWithEd25519({
      keypair: kp,
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
    });

    expect(result.signerId.length).toBe(32);
    expect(result.sigData.length).toBe(64);
    expect(Buffer.from(result.signerId)).toEqual(
      Buffer.from(kp.rawPublicKey()),
    );

    const payload32 = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
    });
    expect(verifyEd25519(result.signerId, payload32, result.sigData)).toBe(
      true,
    );
  });

  it("produces valid Ed25519 signature over V2 auth payload (with address)", () => {
    const kp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();
    const addr = Keypair.random().publicKey();

    const result = signAuthEntryWithEd25519({
      keypair: kp,
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
      address: addr,
    });

    expect(result.sigData.length).toBe(64);

    const v2Payload = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
      address: addr,
    });
    expect(verifyEd25519(result.signerId, v2Payload, result.sigData)).toBe(
      true,
    );

    // V1 payload should NOT verify
    const v1Payload = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 500,
      invocation,
    });
    expect(verifyEd25519(result.signerId, v1Payload, result.sigData)).toBe(
      false,
    );
  });
});

describe("signAuthEntryWithMlDsa", () => {
  it("produces valid ML-DSA-65 signature with correct signer_id", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const invocation = makeDummyInvocation();

    const result = signAuthEntryWithMlDsa({
      level: "ML-DSA-65",
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
      networkPassphrase: Networks.TESTNET,
      nonce: 99n,
      signatureExpirationLedger: 750,
      invocation,
    });

    expect(result.signerId.length).toBe(32);
    expect(Buffer.from(result.signerId)).toEqual(
      Buffer.from(computeMlDsaKeyHash(kp.publicKey)),
    );

    const decoded = decodeMlDsaSignatureData(result.sigData);
    expect(Buffer.from(decoded.publicKey)).toEqual(Buffer.from(kp.publicKey));

    const payload32 = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 99n,
      signatureExpirationLedger: 750,
      invocation,
    });
    expect(
      verifyMlDsa("ML-DSA-65", kp.publicKey, payload32, decoded.signature),
    ).toBe(true);
  });

  it("produces valid ML-DSA-65 signature over V2 auth payload (with address)", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const invocation = makeDummyInvocation();
    const addr = Keypair.random().publicKey();

    const result = signAuthEntryWithMlDsa({
      level: "ML-DSA-65",
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
      networkPassphrase: Networks.TESTNET,
      nonce: 99n,
      signatureExpirationLedger: 750,
      invocation,
      address: addr,
    });

    const decoded = decodeMlDsaSignatureData(result.sigData);
    const v2Payload = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 99n,
      signatureExpirationLedger: 750,
      invocation,
      address: addr,
    });
    expect(
      verifyMlDsa("ML-DSA-65", kp.publicKey, v2Payload, decoded.signature),
    ).toBe(true);

    // V1 payload should NOT verify
    const v1Payload = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 99n,
      signatureExpirationLedger: 750,
      invocation,
    });
    expect(
      verifyMlDsa("ML-DSA-65", kp.publicKey, v1Payload, decoded.signature),
    ).toBe(false);
  });

  it("uses custom context when provided", () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const invocation = makeDummyInvocation();

    const result = signAuthEntryWithMlDsa({
      level: "ML-DSA-44",
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
      context: "nido-mldsa-v1",
    });

    const decoded = decodeMlDsaSignatureData(result.sigData);
    const payload32 = computeSorobanAuthPayloadHash({
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
    });

    expect(
      verifyMlDsa("ML-DSA-44", kp.publicKey, payload32, decoded.signature, {
        context: "nido-mldsa-v1",
      }),
    ).toBe(true);

    expect(
      verifyMlDsa("ML-DSA-44", kp.publicKey, payload32, decoded.signature, {
        context: DEFAULT_VERIFIER_CONTEXT,
      }),
    ).toBe(false);
  });
});

describe("assembleHybridAuthEntry", () => {
  it("sorts signatures ascending by signer_id and builds valid AuthEntry", () => {
    const edKp = generateEd25519Keypair();
    const mlKp = generateMlDsaKeypair("ML-DSA-65");
    const invocation = makeDummyInvocation();

    const edSig = signAuthEntryWithEd25519({
      keypair: edKp,
      networkPassphrase: Networks.TESTNET,
      nonce: 10n,
      signatureExpirationLedger: 200,
      invocation,
    });

    const mlSig = signAuthEntryWithMlDsa({
      level: "ML-DSA-65",
      secretKey: mlKp.secretKey,
      publicKey: mlKp.publicKey,
      networkPassphrase: Networks.TESTNET,
      nonce: 10n,
      signatureExpirationLedger: 200,
      invocation,
    });

    const vaultAddress = Keypair.random().publicKey();

    const authEntry = assembleHybridAuthEntry({
      rootInvocation: invocation,
      vaultAddress,
      nonce: 10n,
      signatureExpirationLedger: 200,
      signatures: [mlSig, edSig],
    });

    const xdrBytes = authEntry.toXDR();
    expect(xdrBytes.length).toBeGreaterThan(0);

    const roundtrip = xdr.SorobanAuthorizationEntry.fromXDR(xdrBytes);
    const creds = getAddrCreds(roundtrip.credentials);
    expect(creds.signatureExpirationLedger).toBe(200);

    const sigVec = creds.signature.vec;
    expect(sigVec).toBeTruthy();
    expect(sigVec.length).toBe(2);
  });

  it("produces V2 credentials when available", () => {
    const edKp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();
    const edSig = signAuthEntryWithEd25519({
      keypair: edKp,
      networkPassphrase: Networks.TESTNET,
      nonce: 10n,
      signatureExpirationLedger: 200,
      invocation,
    });

    const authEntry = assembleHybridAuthEntry({
      rootInvocation: invocation,
      vaultAddress: Keypair.random().publicKey(),
      nonce: 10n,
      signatureExpirationLedger: 200,
      signatures: [edSig],
    });

    const roundtrip = xdr.SorobanAuthorizationEntry.fromXDR(authEntry.toXDR());
    const hasV2 =
      typeof xdr.SorobanCredentials.sorobanCredentialsAddressV2 === "function";
    if (hasV2) {
      expect(roundtrip.credentials.type).toBe("sorobanCredentialsAddressV2");
    } else {
      expect(roundtrip.credentials.type).toBe("sorobanCredentialsAddress");
    }
  });

  it("throws on duplicate signer_id", () => {
    const kp = generateEd25519Keypair();
    const invocation = makeDummyInvocation();

    const sig = signAuthEntryWithEd25519({
      keypair: kp,
      networkPassphrase: Networks.TESTNET,
      nonce: 1n,
      signatureExpirationLedger: 100,
      invocation,
    });

    expect(() =>
      assembleHybridAuthEntry({
        rootInvocation: invocation,
        vaultAddress: Keypair.random().publicKey(),
        nonce: 1n,
        signatureExpirationLedger: 100,
        signatures: [sig, sig],
      }),
    ).toThrow("Duplicate signer_id");
  });
});

describe("createDummyHybridSignatures", () => {
  it("creates Ed25519 dummy with 64-byte sig", () => {
    const dummies = createDummyHybridSignatures([
      {
        signerId: new Uint8Array(32).fill(0x01),
        kind: SignerKind.Ed25519,
      },
    ]);

    expect(dummies.length).toBe(1);
    expect(dummies[0]!.sigData.length).toBe(ED25519_SIG_LENGTH);
  });

  it("creates ML-DSA-44 dummy with correct XDR-wrapped size", () => {
    const dummies = createDummyHybridSignatures([
      {
        signerId: new Uint8Array(32).fill(0x02),
        kind: SignerKind.MlDsa44,
      },
    ]);

    expect(dummies.length).toBe(1);
    const decoded = decodeMlDsaSignatureData(dummies[0]!.sigData);
    expect(decoded.publicKey.length).toBe(1312);
    expect(decoded.signature.length).toBe(MLDSA44_SIG_LENGTH);
  });

  it("creates ML-DSA-65 dummy with correct XDR-wrapped size", () => {
    const dummies = createDummyHybridSignatures([
      {
        signerId: new Uint8Array(32).fill(0x03),
        kind: SignerKind.MlDsa65,
      },
    ]);

    const decoded = decodeMlDsaSignatureData(dummies[0]!.sigData);
    expect(decoded.publicKey.length).toBe(1952);
    expect(decoded.signature.length).toBe(MLDSA65_SIG_LENGTH);
  });

  it("creates ML-DSA-87 dummy with correct XDR-wrapped size", () => {
    const dummies = createDummyHybridSignatures([
      {
        signerId: new Uint8Array(32).fill(0x04),
        kind: SignerKind.MlDsa87,
      },
    ]);

    const decoded = decodeMlDsaSignatureData(dummies[0]!.sigData);
    expect(decoded.publicKey.length).toBe(2592);
    expect(decoded.signature.length).toBe(MLDSA87_SIG_LENGTH);
  });

  it("creates mixed dummy signatures", () => {
    const dummies = createDummyHybridSignatures([
      { signerId: new Uint8Array(32).fill(0xaa), kind: SignerKind.Ed25519 },
      { signerId: new Uint8Array(32).fill(0xbb), kind: SignerKind.MlDsa65 },
    ]);

    expect(dummies.length).toBe(2);
    expect(dummies[0]!.sigData.length).toBe(ED25519_SIG_LENGTH);
    expect(dummies[1]!.sigData.length).toBeGreaterThan(ED25519_SIG_LENGTH);
  });
});

describe("signer_id ascending sort invariant", () => {
  it("three signers are sorted correctly regardless of input order", () => {
    const ids = [
      new Uint8Array(32).fill(0xff),
      new Uint8Array(32).fill(0x00),
      new Uint8Array(32).fill(0x80),
    ];

    const sigs: SignerSignatureInput[] = ids.map((id) => ({
      signerId: id,
      sigData: new Uint8Array(64).fill(0x01),
    }));

    const authEntry = assembleHybridAuthEntry({
      rootInvocation: makeDummyInvocation(),
      vaultAddress: Keypair.random().publicKey(),
      nonce: 1n,
      signatureExpirationLedger: 100,
      signatures: sigs,
    });

    const xdrBytes = authEntry.toXDR();
    expect(xdrBytes.length).toBeGreaterThan(0);

    const roundtrip = xdr.SorobanAuthorizationEntry.fromXDR(xdrBytes);
    const creds = getAddrCreds(roundtrip.credentials);
    const vec = creds.signature.vec;
    expect(vec.length).toBe(3);

    const extractedIds = vec.map((entry: unknown) => {
      const scVal = entry as {
        map: Array<{
          key: { sym: { toString(): string } };
          val: { bytes: { value: Uint8Array } };
        }>;
      };
      const signerIdEntry = scVal.map.find(
        (e) => e.key.sym.toString() === "signer_id",
      );
      return Buffer.from(signerIdEntry!.val.bytes.value);
    });

    for (let i = 1; i < extractedIds.length; i++) {
      const prev = extractedIds[i - 1]!;
      const curr = extractedIds[i]!;
      const cmp = Buffer.compare(prev, curr);
      expect(cmp).toBeLessThan(0);
    }
  });
});
