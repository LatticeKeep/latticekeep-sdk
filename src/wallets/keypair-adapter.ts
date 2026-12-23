import { Keypair, TransactionBuilder } from "@stellar/stellar-sdk";
import { signEd25519 } from "../crypto/ed25519.js";
import type { Ed25519WalletAdapter } from "./types.js";

export class KeypairWalletAdapter implements Ed25519WalletAdapter {
  readonly name = "keypair";
  private readonly keypair: Keypair;

  constructor(keypair: Keypair) {
    this.keypair = keypair;
  }

  static fromSecret(secret: string): KeypairWalletAdapter {
    return new KeypairWalletAdapter(Keypair.fromSecret(secret));
  }

  async getPublicKey(): Promise<string> {
    return this.keypair.publicKey();
  }

  async signTransaction(
    txXdr: string,
    networkPassphrase: string,
  ): Promise<string> {
    const tx = TransactionBuilder.fromXDR(txXdr, networkPassphrase);
    tx.sign(this.keypair);
    return tx.toXDR();
  }

  async signAuthPayload(payload32: Uint8Array): Promise<Uint8Array> {
    return signEd25519(this.keypair, payload32);
  }

  getKeypair(): Keypair {
    return this.keypair;
  }
}
