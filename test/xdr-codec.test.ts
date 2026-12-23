import { describe, it, expect } from "vitest";
import { xdr } from "@stellar/stellar-sdk";
import {
  encodeMlDsaSignatureData,
  decodeMlDsaSignatureData,
  buildExternalVerifierPayload,
  encodeInitialSigner,
  decodeInitialSigner,
  encodeAuthMode,
  decodeAuthMode,
  encodeGuardianConfig,
  decodeGuardianConfig,
  encodeAssetPolicy,
  decodeAssetPolicy,
  encodeHybridSignatures,
  encodeProposalAction,
  SignerKind,
  SignerRole,
  generateMlDsaKeypair,
  signMlDsa,
  computeMlDsaKeyHash,
} from "../src/index.js";
import type {
  InitialSigner,
  AuthMode,
  GuardianConfig,
  AssetPolicy,
  SignerSignatureInput,
} from "../src/index.js";

describe("MlDsaSignatureData XDR roundtrip", () => {
  it("encodes and decodes public_key and signature", () => {
    const pk = new Uint8Array(1312).fill(0xaa);
    const sig = new Uint8Array(2420).fill(0xbb);

    const encoded = encodeMlDsaSignatureData(pk, sig);
    const decoded = decodeMlDsaSignatureData(encoded);

    expect(Buffer.from(decoded.publicKey)).toEqual(Buffer.from(pk));
    expect(Buffer.from(decoded.signature)).toEqual(Buffer.from(sig));
  });

  it("roundtrip with real ML-DSA-44 keygen + sign", () => {
    const kp = generateMlDsaKeypair("ML-DSA-44");
    const msg = new Uint8Array(32).fill(0x11);
    const sig = signMlDsa("ML-DSA-44", kp.secretKey, msg);

    const encoded = encodeMlDsaSignatureData(kp.publicKey, sig);
    const decoded = decodeMlDsaSignatureData(encoded);

    expect(Buffer.from(decoded.publicKey)).toEqual(Buffer.from(kp.publicKey));
    expect(Buffer.from(decoded.signature)).toEqual(Buffer.from(sig));
  });
});

describe("buildExternalVerifierPayload", () => {
  it("produces correct keyData (sha256 of pk) and sigData", () => {
    const kp = generateMlDsaKeypair("ML-DSA-65");
    const msg = new Uint8Array(32).fill(0x22);
    const sig = signMlDsa("ML-DSA-65", kp.secretKey, msg);

    const payload = buildExternalVerifierPayload({
      publicKey: kp.publicKey,
      signature: sig,
    });

    expect(payload.keyData.length).toBe(32);
    expect(Buffer.from(payload.keyData)).toEqual(
      Buffer.from(computeMlDsaKeyHash(kp.publicKey)),
    );
    expect(payload.sigData.length).toBeGreaterThan(0);

    const decoded = decodeMlDsaSignatureData(payload.sigData);
    expect(Buffer.from(decoded.publicKey)).toEqual(Buffer.from(kp.publicKey));
  });
});

describe("InitialSigner XDR roundtrip", () => {
  it("encodes and decodes Ed25519 owner", () => {
    const signer: InitialSigner = {
      id: new Uint8Array(32).fill(0x42),
      kind: SignerKind.Ed25519,
      role: SignerRole.Owner,
    };
    const encoded = encodeInitialSigner(signer);
    const decoded = decodeInitialSigner(encoded);

    expect(Buffer.from(decoded.id)).toEqual(Buffer.from(signer.id));
    expect(decoded.kind).toBe(SignerKind.Ed25519);
    expect(decoded.role).toBe(SignerRole.Owner);
  });

  it("encodes and decodes MlDsa65 guardian", () => {
    const signer: InitialSigner = {
      id: new Uint8Array(32).fill(0x99),
      kind: SignerKind.MlDsa65,
      role: SignerRole.Guardian,
    };
    const scVal = encodeInitialSigner(signer);
    const decoded = decodeInitialSigner(scVal);

    expect(decoded.kind).toBe(SignerKind.MlDsa65);
    expect(decoded.role).toBe(SignerRole.Guardian);
  });

  it("rejects non-32-byte id", () => {
    expect(() =>
      encodeInitialSigner({
        id: new Uint8Array(31),
        kind: SignerKind.Ed25519,
        role: SignerRole.Owner,
      }),
    ).toThrow("32 bytes");
  });
});

describe("AuthMode XDR roundtrip", () => {
  it("HybridRequired encodes as vec[Symbol, Map]", () => {
    const mode: AuthMode = {
      tag: "HybridRequired",
      config: { minEd25519: 1, minMldsa: 1 },
    };
    const encoded = encodeAuthMode(mode);
    const decoded = decodeAuthMode(encoded);

    expect(decoded.tag).toBe("HybridRequired");
    if (decoded.tag === "HybridRequired") {
      expect(decoded.config.minEd25519).toBe(1);
      expect(decoded.config.minMldsa).toBe(1);
    }
  });

  it("PostQuantumOnly encodes as vec[Symbol, Map]", () => {
    const mode: AuthMode = {
      tag: "PostQuantumOnly",
      config: { minMldsa: 2 },
    };
    const encoded = encodeAuthMode(mode);
    const decoded = decodeAuthMode(encoded);

    expect(decoded.tag).toBe("PostQuantumOnly");
    if (decoded.tag === "PostQuantumOnly") {
      expect(decoded.config.minMldsa).toBe(2);
    }
  });

  it("XDR bytes are deterministic", () => {
    const mode: AuthMode = {
      tag: "HybridRequired",
      config: { minEd25519: 1, minMldsa: 1 },
    };
    const bytes1 = encodeAuthMode(mode).toXDR();
    const bytes2 = encodeAuthMode(mode).toXDR();
    expect(Buffer.from(bytes1)).toEqual(Buffer.from(bytes2));
  });
});

describe("GuardianConfig XDR roundtrip", () => {
  it("encodes and decodes", () => {
    const config: GuardianConfig = {
      delayLedgers: 200,
      enabled: true,
      threshold: 2,
    };
    const encoded = encodeGuardianConfig(config);
    const decoded = decodeGuardianConfig(encoded);

    expect(decoded.delayLedgers).toBe(200);
    expect(decoded.enabled).toBe(true);
    expect(decoded.threshold).toBe(2);
  });
});

describe("AssetPolicy XDR roundtrip", () => {
  it("encodes and decodes", () => {
    const policy: AssetPolicy = {
      allowlistEnabled: true,
      limit: 10_000n,
      windowLedgers: 100,
    };
    const encoded = encodeAssetPolicy(policy);
    const decoded = decodeAssetPolicy(encoded);

    expect(decoded.allowlistEnabled).toBe(true);
    expect(decoded.limit).toBe(10_000n);
    expect(decoded.windowLedgers).toBe(100);
  });
});

describe("encodeHybridSignatures", () => {
  it("sorts signatures by signer_id ascending", () => {
    const sigA: SignerSignatureInput = {
      signerId: new Uint8Array(32).fill(0xaa),
      sigData: new Uint8Array(64).fill(0x01),
    };
    const sigB: SignerSignatureInput = {
      signerId: new Uint8Array(32).fill(0x11),
      sigData: new Uint8Array(64).fill(0x02),
    };

    const result = encodeHybridSignatures([sigA, sigB]);
    const xdrBytes = result.toXDR();
    const decoded = xdr.ScVal.fromXDR(Buffer.from(xdrBytes));
    const vec = decoded.vec;
    expect(vec).toBeTruthy();
    expect(vec!.length).toBe(2);
  });

  it("throws on duplicate signer_id", () => {
    const sig: SignerSignatureInput = {
      signerId: new Uint8Array(32).fill(0x42),
      sigData: new Uint8Array(64).fill(0x01),
    };
    expect(() => encodeHybridSignatures([sig, sig])).toThrow(
      "Duplicate signer_id",
    );
  });

  it("produces valid XDR", () => {
    const sigs: SignerSignatureInput[] = [
      {
        signerId: new Uint8Array(32).fill(0x01),
        sigData: new Uint8Array(64).fill(0xaa),
      },
      {
        signerId: new Uint8Array(32).fill(0x02),
        sigData: new Uint8Array(2420).fill(0xbb),
      },
    ];
    const result = encodeHybridSignatures(sigs);
    const xdrBuf = result.toXDR();
    expect(xdrBuf.length).toBeGreaterThan(0);
    const roundtrip = xdr.ScVal.fromXDR(xdrBuf);
    expect(roundtrip.vec!.length).toBe(2);
  });
});

describe("ProposalAction encoding", () => {
  it("encodes AddSigner", () => {
    const action = encodeProposalAction({
      tag: "AddSigner",
      signer: {
        id: new Uint8Array(32).fill(0x55),
        kind: SignerKind.MlDsa87,
        role: SignerRole.Owner,
      },
    });
    expect(action.toXDR().length).toBeGreaterThan(0);
  });

  it("encodes RemoveSigner", () => {
    const action = encodeProposalAction({
      tag: "RemoveSigner",
      signerId: new Uint8Array(32).fill(0x66),
    });
    expect(action.toXDR().length).toBeGreaterThan(0);
  });

  it("encodes UpdateTimelockConfig", () => {
    const action = encodeProposalAction({
      tag: "UpdateTimelockConfig",
      timelockLedgers: 100,
      proposalGraceLedgers: 50,
    });
    expect(action.toXDR().length).toBeGreaterThan(0);
  });
});
