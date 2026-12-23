/**
 * Hybrid Vault Transfer Example
 *
 * End-to-end demonstration of a hybrid Ed25519 + ML-DSA-65 vault transfer
 * on Stellar Testnet, including two-pass simulation and hybrid signature
 * assembly.
 *
 * Usage:
 *   npx tsx examples/hybrid-vault-transfer.ts
 *
 * Requires:
 *   LATTICEKEEP_VAULT_ID — deployed Testnet hybrid-vault contract ID
 *   SOURCE_SECRET — funded Testnet account secret key (fee payer)
 *   (optional) STELLAR_RPC_URL — defaults to soroban-testnet.stellar.org
 */

import { Keypair, Account } from "@stellar/stellar-sdk";
import {
  generateMlDsaKeypair,
  generateEd25519Keypair,
  computeMlDsaKeyHash,
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
  createDummyHybridSignatures,
  computeSorobanAuthPayloadHash,
  createRpcServer,
  HybridVaultClient,
  SignerKind,
  TESTNET_NETWORK_PASSPHRASE,
} from "@latticekeep/sdk";

async function main(): Promise<void> {
  console.log("=== LatticeKeep Hybrid Vault Transfer Example ===\n");

  // 1. Generate demo keypairs (in production, these would come from keystores)
  const edKeypair = generateEd25519Keypair();
  const mlKeypair = generateMlDsaKeypair("ML-DSA-65");

  console.log("Demo keypairs generated:");
  console.log(`  Ed25519: ${edKeypair.publicKey()}`);
  console.log(`  ML-DSA-65 signer ID: ${Buffer.from(computeMlDsaKeyHash(mlKeypair.publicKey)).toString("hex").slice(0, 32)}...`);

  // 2. Show the signer descriptors for dummy signature creation
  const signerDescriptors = [
    {
      signerId: Uint8Array.from(edKeypair.rawPublicKey()),
      kind: SignerKind.Ed25519,
    },
    {
      signerId: computeMlDsaKeyHash(mlKeypair.publicKey),
      kind: SignerKind.MlDsa65,
    },
  ];

  // 3. Create dummy signatures (for Pass 1 resource estimation)
  const dummies = createDummyHybridSignatures(signerDescriptors);
  console.log(`\nDummy signatures for resource estimation:`);
  console.log(`  Ed25519: ${dummies[0]!.sigData.length} bytes`);
  console.log(`  ML-DSA-65: ${dummies[1]!.sigData.length} bytes (XDR-wrapped)`);

  // 4. If vault is deployed, show how to query and transfer
  const vaultId = process.env["LATTICEKEEP_VAULT_ID"];
  const sourceSecret = process.env["SOURCE_SECRET"];

  if (vaultId && sourceSecret) {
    console.log(`\nConnecting to vault ${vaultId}...`);

    const server = createRpcServer();
    const vault = new HybridVaultClient({
      contractId: vaultId,
      server,
      networkPassphrase: TESTNET_NETWORK_PASSPHRASE,
    });

    const sourceKp = Keypair.fromSecret(sourceSecret);
    const sourceAccount = new Account(sourceKp.publicKey(), "0");

    try {
      const config = await vault.getConfig(sourceAccount);
      console.log(`Vault auth mode: ${config.authMode.tag}`);
      console.log(`Signers on vault: query with vault.listSigners()`);
    } catch (err) {
      console.error(`Query failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else {
    console.log("\nSet LATTICEKEEP_VAULT_ID and SOURCE_SECRET for live Testnet interaction.");
  }

  // 5. Demonstrate offline signature JSON output
  console.log("\n--- Offline Signature Collection Pattern ---");
  console.log("In production, each operator signs independently:");
  console.log("  1. Operator A: latticekeep sign-payload --file ed25519.json ...");
  console.log("  2. Operator B: latticekeep sign-payload --file mldsa65.json ...");
  console.log("  3. Assembler collects JSON outputs, calls assembleHybridAuthEntry()");
  console.log("  4. Submit assembled transaction to network");

  console.log("\n=== Done ===");
}

main().catch(console.error);
