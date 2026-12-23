export interface Ed25519WalletAdapter {
  readonly name: string;
  getPublicKey(): Promise<string>;
  signTransaction(txXdr: string, networkPassphrase: string): Promise<string>;
  signAuthPayload(payload32: Uint8Array): Promise<Uint8Array>;
}
