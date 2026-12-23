import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    help: { type: "boolean", short: "h" },
    version: { type: "boolean", short: "V" },
  },
  allowPositionals: true,
  strict: false,
});

if (values.version) {
  console.log("latticekeep 0.1.0");
  process.exit(0);
}

if (values.help) {
  console.log(`latticekeep 0.1.0 — LatticeKeep SDK CLI

Usage: latticekeep <command> [options]

Commands:
  keygen          Generate an Ed25519 or ML-DSA keypair
  inspect-key     Print public key / signer_id from a keystore file
  sign-payload    Sign a 32-byte Soroban auth payload offline
  vault-info      Query vault config from Testnet RPC
  fund-testnet    Fund a Testnet account via Friendbot

Options:
  -h, --help      Show this help
  -V, --version   Show version`);
  process.exit(0);
}

console.error("Unknown command. Run 'latticekeep --help' for usage.");
process.exit(1);
