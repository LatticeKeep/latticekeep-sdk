import { rpc } from "@stellar/stellar-sdk";
import {
  TESTNET_RPC_URL,
  TESTNET_NETWORK_PASSPHRASE,
} from "../constants.js";
import { MainnetRefusedError } from "../errors.js";

export interface LatticeKeepRpcOptions {
  rpcUrl?: string;
  networkPassphrase?: string;
  allowMainnet?: boolean;
}

const MAINNET_PASSPHRASE = "Public Global Stellar Network ; September 2015";

export function createRpcServer(options?: LatticeKeepRpcOptions): rpc.Server {
  const url = options?.rpcUrl ?? TESTNET_RPC_URL;
  const passphrase = options?.networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;

  if (passphrase === MAINNET_PASSPHRASE && !options?.allowMainnet) {
    throw new MainnetRefusedError();
  }

  return new rpc.Server(url, { allowHttp: url.startsWith("http://") });
}

export function getNetworkPassphrase(options?: LatticeKeepRpcOptions): string {
  return options?.networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
}
