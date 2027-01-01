import { parseArgs } from "node:util";
import { readFile, writeFile } from "node:fs/promises";
import { generateMlDsaKeypair, computeMlDsaKeyHash } from "../crypto/mldsa.js";
import { generateEd25519Keypair } from "../crypto/ed25519.js";
import {
  encryptMlDsaKeystore,
  decryptMlDsaKeystore,
} from "../crypto/keystore.js";
import { signMlDsa } from "../crypto/mldsa.js";
import { fundTestnetAccount } from "../rpc/friendbot.js";
import { createRpcServer, getNetworkPassphrase } from "../rpc/client.js";
import { HybridVaultClient } from "../contracts/vault-client.js";
import { Account } from "@stellar/stellar-sdk";
import type { MlDsaLevel } from "../constants.js";
import type { MlDsaKeypair, EncryptedKeystore } from "../types.js";

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const HELP = `latticekeep 0.1.0 — LatticeKeep SDK CLI

Usage: latticekeep <command> [options]

Commands:
  keygen          Generate an Ed25519 or ML-DSA keypair
  inspect-key     Print public key / signer_id from a keystore file
  sign-payload    Sign a 32-byte Soroban auth payload offline
  vault-info      Query vault config from Testnet RPC
  fund-testnet    Fund a Testnet account via Friendbot

Options:
  -h, --help      Show this help
  -V, --version   Show version`;

const { values, positionals } = parseArgs({
  options: {
    help: { type: "boolean", short: "h" },
    version: { type: "boolean", short: "V" },
    kind: { type: "string" },
    out: { type: "string" },
    "password-env": { type: "string" },
    file: { type: "string" },
    "payload-hex": { type: "string" },
    context: { type: "string" },
    vault: { type: "string" },
    rpc: { type: "string" },
    account: { type: "string" },
  },
  allowPositionals: true,
  strict: false,
});

if (values.version) {
  console.log("latticekeep 0.1.0");
  process.exit(0);
}

if (values.help && !positionals[0]) {
  console.log(HELP);
  process.exit(0);
}

const command = positionals[0];

async function runKeygen(): Promise<void> {
  const kind = (values.kind as string | undefined) ?? "ed25519";
  const outFile = values.out as string | undefined;
  const passwordEnv = values["password-env"] as string | undefined;

  if (kind === "ed25519") {
    const kp = generateEd25519Keypair();
    console.log(`Public Key: ${kp.publicKey()}`);
    console.log(`Secret Key: ${kp.secret()}`);
    console.log(
      `Signer ID (raw 32 bytes): ${toHex(Uint8Array.from(kp.rawPublicKey()))}`,
    );
    return;
  }

  const mldsaLevels: Record<string, MlDsaLevel> = {
    mldsa44: "ML-DSA-44",
    mldsa65: "ML-DSA-65",
    mldsa87: "ML-DSA-87",
  };
  const level = mldsaLevels[kind];
  if (!level) {
    console.error(
      `Unknown kind: ${kind}. Use: ed25519, mldsa44, mldsa65, mldsa87`,
    );
    process.exit(1);
  }

  const kp = generateMlDsaKeypair(level);
  console.log(`Level: ${level}`);
  console.log(`Signer ID (SHA-256 of public key): ${toHex(kp.publicKeyHash)}`);
  console.log(`Public Key Length: ${kp.publicKey.length} bytes`);

  if (outFile) {
    const password = passwordEnv ? process.env[passwordEnv] : undefined;
    if (!password) {
      console.error(
        `Password env var ${passwordEnv ?? "LATTICEKEEP_KEYSTORE_PASSWORD"} not set`,
      );
      process.exit(1);
    }
    const keystore = await encryptMlDsaKeystore(kp, password);
    await writeFile(outFile, JSON.stringify(keystore, null, 2));
    console.log(`Encrypted keystore written to: ${outFile}`);
  } else {
    console.log(
      "\nWARNING: No --out specified. Secret key is ephemeral and will be lost.",
    );
    console.log(
      "Use --out keystore.json --password-env LATTICEKEEP_KEYSTORE_PASSWORD to save.",
    );
  }
}

async function runInspectKey(): Promise<void> {
  const file = values.file as string | undefined;
  if (!file) {
    console.error("--file is required");
    process.exit(1);
  }

  const content = await readFile(file, "utf-8");
  const keystore = JSON.parse(content) as {
    level: string;
    publicKeyHash: string;
    version: number;
  };
  console.log(`Version: ${keystore.version}`);
  console.log(`Level: ${keystore.level}`);
  console.log(`Signer ID (public key hash): ${keystore.publicKeyHash}`);
}

async function runSignPayload(): Promise<void> {
  const file = values.file as string | undefined;
  const passwordEnv = values["password-env"] as string | undefined;
  const payloadHex = values["payload-hex"] as string | undefined;
  const context =
    (values.context as string | undefined) ?? "latticekeep-mldsa-v1";

  if (!file || !payloadHex) {
    console.error("--file and --payload-hex are required");
    process.exit(1);
  }

  if (payloadHex.length !== 64) {
    console.error("--payload-hex must be exactly 64 hex characters (32 bytes)");
    process.exit(1);
  }

  const password = passwordEnv ? process.env[passwordEnv] : undefined;
  if (!password) {
    console.error(
      `Password env var ${passwordEnv ?? "LATTICEKEEP_KEYSTORE_PASSWORD"} not set`,
    );
    process.exit(1);
  }

  const content = await readFile(file, "utf-8");
  const keystore = JSON.parse(content) as EncryptedKeystore;

  let kp: MlDsaKeypair;
  try {
    kp = await decryptMlDsaKeystore(keystore, password);
  } catch (err) {
    console.error(
      `Failed to decrypt keystore: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }

  const payload = fromHex(payloadHex);
  const signature = signMlDsa(kp.level, kp.secretKey, payload, { context });

  const output = {
    signerId: toHex(computeMlDsaKeyHash(kp.publicKey)),
    level: kp.level,
    context,
    payloadHex,
    signatureHex: toHex(signature),
    publicKeyHex: toHex(kp.publicKey),
  };

  console.log(JSON.stringify(output, null, 2));
}

async function runVaultInfo(): Promise<void> {
  const vault = values.vault as string | undefined;
  const rpcUrl = values.rpc as string | undefined;

  if (!vault) {
    console.error("--vault <C...> is required");
    process.exit(1);
  }

  const server = createRpcServer({ rpcUrl });
  const passphrase = getNetworkPassphrase({ rpcUrl });

  const client = new HybridVaultClient({
    contractId: vault,
    server,
    networkPassphrase: passphrase,
  });

  const dummyAccount = new Account(
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    "0",
  );

  try {
    const config = await client.getConfig(dummyAccount);
    const replacer = (_key: string, value: unknown): unknown =>
      typeof value === "bigint" ? value.toString() : value;
    console.log(JSON.stringify(config, replacer, 2));
  } catch (err) {
    console.error(
      `Failed to query vault: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
}

async function runFundTestnet(): Promise<void> {
  const account = values.account as string | undefined;
  if (!account) {
    console.error("--account <G...> is required");
    process.exit(1);
  }

  try {
    const result = await fundTestnetAccount(account);
    console.log(`Funded ${result.account} on Testnet via Friendbot`);
  } catch (err) {
    console.error(
      `Failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
}

async function main(): Promise<void> {
  switch (command) {
    case "keygen":
      await runKeygen();
      break;
    case "inspect-key":
      await runInspectKey();
      break;
    case "sign-payload":
      await runSignPayload();
      break;
    case "vault-info":
      await runVaultInfo();
      break;
    case "fund-testnet":
      await runFundTestnet();
      break;
    default:
      console.error("Unknown command. Run 'latticekeep --help' for usage.");
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
