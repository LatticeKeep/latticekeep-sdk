/**
 * OpenZeppelin Verifier Interop Example
 *
 * Demonstrates creating an ML-DSA keypair, signing a message,
 * and building the external verifier payload compatible with
 * the latticekeep-contracts mldsa-verifier (OpenZeppelin Verifier ABI).
 *
 * Usage:
 *   npx tsx examples/oz-verifier-interop.ts
 *
 * Requires:
 *   LATTICEKEEP_VERIFIER_ID — deployed Testnet mldsa-verifier contract ID
 *   (optional) STELLAR_RPC_URL — defaults to soroban-testnet.stellar.org
 */

import {
  generateMlDsaKeypair,
  signMlDsa,
  verifyMlDsa,
  buildExternalVerifierPayload,
  DEFAULT_VERIFIER_CONTEXT,
} from "@latticekeep/sdk";

async function main(): Promise<void> {
  console.log("=== LatticeKeep OpenZeppelin Verifier Interop ===\n");

  // 1. Generate ML-DSA-65 keypair
  const keypair = generateMlDsaKeypair("ML-DSA-65");
  console.log(`ML-DSA-65 keypair generated`);
  console.log(`  Public key: ${keypair.publicKey.length} bytes`);
  console.log(`  Signer ID (SHA-256): ${Buffer.from(keypair.publicKeyHash).toString("hex").slice(0, 32)}...`);

  // 2. Sign a 32-byte message (simulating a Soroban signature_payload hash)
  const message = new Uint8Array(32);
  crypto.getRandomValues(message);
  console.log(`\nMessage (32 bytes): ${Buffer.from(message).toString("hex").slice(0, 32)}...`);

  const signature = signMlDsa("ML-DSA-65", keypair.secretKey, message, {
    context: DEFAULT_VERIFIER_CONTEXT,
  });
  console.log(`Signature: ${signature.length} bytes`);

  // 3. Verify locally
  const valid = verifyMlDsa("ML-DSA-65", keypair.publicKey, message, signature, {
    context: DEFAULT_VERIFIER_CONTEXT,
  });
  console.log(`Local verification: ${valid ? "PASS" : "FAIL"}`);

  // 4. Build the external verifier payload
  const payload = buildExternalVerifierPayload({
    publicKey: keypair.publicKey,
    signature,
  });
  console.log(`\nExternal verifier payload built:`);
  console.log(`  keyData (SHA-256 commitment): ${payload.keyData.length} bytes`);
  console.log(`  sigData (MlDsaSignatureData XDR): ${payload.sigData.length} bytes`);

  // 5. If LATTICEKEEP_VERIFIER_ID is set, verify on-chain
  const verifierId = process.env["LATTICEKEEP_VERIFIER_ID"];
  if (verifierId) {
    console.log(`\nOn-chain verification with ${verifierId}...`);
    console.log("(Requires a funded Testnet account and deployed verifier)");
    // On-chain verification would use MlDsaVerifierClient here
  } else {
    console.log("\nSet LATTICEKEEP_VERIFIER_ID to verify on-chain.");
  }

  console.log("\n=== Done ===");
}

main().catch(console.error);
