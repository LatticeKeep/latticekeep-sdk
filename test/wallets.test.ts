import { describe, it, expect } from "vitest";
import {
  Keypair,
  Networks,
  TransactionBuilder,
  Account,
  Operation,
  Asset,
} from "@stellar/stellar-sdk";
import { KeypairWalletAdapter, FreighterWalletAdapter } from "../src/index.js";

describe("KeypairWalletAdapter", () => {
  it("returns correct public key", async () => {
    const kp = Keypair.random();
    const adapter = new KeypairWalletAdapter(kp);
    const pubkey = await adapter.getPublicKey();
    expect(pubkey).toBe(kp.publicKey());
  });

  it("creates from secret string", async () => {
    const kp = Keypair.random();
    const adapter = KeypairWalletAdapter.fromSecret(kp.secret());
    const pubkey = await adapter.getPublicKey();
    expect(pubkey).toBe(kp.publicKey());
  });

  it("signs a transaction", async () => {
    const kp = Keypair.random();
    const adapter = new KeypairWalletAdapter(kp);

    const source = new Account(kp.publicKey(), "100");
    const builder = new TransactionBuilder(source, {
      fee: "100",
      networkPassphrase: Networks.TESTNET,
    });
    builder.addOperation(
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: Asset.native(),
        amount: "10",
      }),
    );
    builder.setTimeout(30);
    const tx = builder.build();

    const signedXdr = await adapter.signTransaction(
      tx.toXDR(),
      Networks.TESTNET,
    );
    expect(signedXdr).toBeTruthy();
    expect(signedXdr.length).toBeGreaterThan(0);
  });

  it("signs auth payload (32 bytes)", async () => {
    const kp = Keypair.random();
    const adapter = new KeypairWalletAdapter(kp);
    const payload = new Uint8Array(32).fill(0x42);
    const sig = await adapter.signAuthPayload(payload);
    expect(sig.length).toBe(64);

    const verified = kp.verify(Buffer.from(payload), Buffer.from(sig));
    expect(verified).toBe(true);
  });

  it("name is keypair", () => {
    const adapter = new KeypairWalletAdapter(Keypair.random());
    expect(adapter.name).toBe("keypair");
  });

  it("exposes underlying keypair", () => {
    const kp = Keypair.random();
    const adapter = new KeypairWalletAdapter(kp);
    expect(adapter.getKeypair()).toBe(kp);
  });
});

describe("FreighterWalletAdapter", () => {
  it("name is freighter", () => {
    const adapter = new FreighterWalletAdapter();
    expect(adapter.name).toBe("freighter");
  });

  it("throws when Freighter API is not available", async () => {
    const adapter = new FreighterWalletAdapter();
    await expect(adapter.getPublicKey()).rejects.toThrow(
      "Freighter API not available",
    );
  });

  it("signAuthPayload always throws (unsupported)", async () => {
    const adapter = new FreighterWalletAdapter();
    await expect(adapter.signAuthPayload(new Uint8Array(32))).rejects.toThrow(
      "does not support raw auth payload signing",
    );
  });

  it("refuses Mainnet by default", async () => {
    const adapter = new FreighterWalletAdapter();
    await expect(
      adapter.signTransaction(
        "AAAA",
        "Public Global Stellar Network ; September 2015",
      ),
    ).rejects.toThrow("Mainnet");
  });
});
