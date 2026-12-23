import { describe, it, expect } from "vitest";
import {
  createDummyHybridSignatures,
  SignerKind,
  MLDSA65_SIG_LENGTH,
  ED25519_SIG_LENGTH,
  decodeMlDsaSignatureData,
  createRpcServer,
  MainnetRefusedError,
} from "../src/index.js";

describe("createDummyHybridSignatures (simulator support)", () => {
  it("creates dummy signatures matching expected auth entry sizes", () => {
    const dummies = createDummyHybridSignatures([
      { signerId: new Uint8Array(32).fill(0x01), kind: SignerKind.Ed25519 },
      { signerId: new Uint8Array(32).fill(0x02), kind: SignerKind.MlDsa65 },
    ]);

    expect(dummies.length).toBe(2);
    expect(dummies[0]!.sigData.length).toBe(ED25519_SIG_LENGTH);

    const decoded = decodeMlDsaSignatureData(dummies[1]!.sigData);
    expect(decoded.publicKey.length).toBe(1952);
    expect(decoded.signature.length).toBe(MLDSA65_SIG_LENGTH);
  });
});

describe("createRpcServer", () => {
  it("creates server with default Testnet config", () => {
    const server = createRpcServer();
    expect(server).toBeDefined();
  });

  it("creates server with custom URL", () => {
    const server = createRpcServer({ rpcUrl: "http://localhost:8000" });
    expect(server).toBeDefined();
  });

  it("refuses Mainnet by default", () => {
    expect(() =>
      createRpcServer({
        networkPassphrase: "Public Global Stellar Network ; September 2015",
      }),
    ).toThrow(MainnetRefusedError);
  });

  it("allows Mainnet when explicitly opted in", () => {
    const server = createRpcServer({
      networkPassphrase: "Public Global Stellar Network ; September 2015",
      allowMainnet: true,
    });
    expect(server).toBeDefined();
  });
});
