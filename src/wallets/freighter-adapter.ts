import { TESTNET_NETWORK_PASSPHRASE } from "../constants.js";
import { WalletError, MainnetRefusedError } from "../errors.js";
import type { Ed25519WalletAdapter } from "./types.js";

interface FreighterApi {
  getAddress(): Promise<{ address: string }>;
  signTransaction(
    txXdr: string,
    opts: { networkPassphrase: string },
  ): Promise<{ signedTxXdr: string }>;
  signAuthEntry(
    entryXdr: string,
    opts: { networkPassphrase: string },
  ): Promise<{ signedAuthEntry: string }>;
}

const MAINNET_PASSPHRASE = "Public Global Stellar Network ; September 2015";

export class FreighterWalletAdapter implements Ed25519WalletAdapter {
  readonly name = "freighter";
  private freighter: FreighterApi | undefined;
  private readonly allowMainnet: boolean;

  constructor(options?: { allowMainnet?: boolean }) {
    this.allowMainnet = options?.allowMainnet ?? false;
  }

  private async getFreighter(): Promise<FreighterApi> {
    if (this.freighter) return this.freighter;

    try {
      const moduleName = "@stellar/freighter-api";
      const mod: Record<string, unknown> = await import(moduleName);
      this.freighter = mod as unknown as FreighterApi;
      return this.freighter;
    } catch {
      throw new WalletError(
        "Freighter API not available. Install @stellar/freighter-api and run in a browser environment.",
      );
    }
  }

  private checkNetwork(networkPassphrase: string): void {
    if (networkPassphrase === MAINNET_PASSPHRASE && !this.allowMainnet) {
      throw new MainnetRefusedError();
    }
  }

  async getPublicKey(): Promise<string> {
    const freighter = await this.getFreighter();
    const { address } = await freighter.getAddress();
    return address;
  }

  async signTransaction(
    txXdr: string,
    networkPassphrase?: string,
  ): Promise<string> {
    const passphrase = networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
    this.checkNetwork(passphrase);

    const freighter = await this.getFreighter();
    const { signedTxXdr } = await freighter.signTransaction(txXdr, {
      networkPassphrase: passphrase,
    });
    return signedTxXdr;
  }

  async signAuthPayload(_payload32: Uint8Array): Promise<Uint8Array> {
    throw new WalletError(
      "Freighter does not support raw auth payload signing. " +
        "Use signAuthEntry via the Freighter API directly for SorobanAuthorizationEntry signing.",
    );
  }

  async signAuthEntry(
    entryXdr: string,
    networkPassphrase?: string,
  ): Promise<string> {
    const passphrase = networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
    this.checkNetwork(passphrase);

    const freighter = await this.getFreighter();
    const { signedAuthEntry } = await freighter.signAuthEntry(entryXdr, {
      networkPassphrase: passphrase,
    });
    return signedAuthEntry;
  }
}
