# @latticekeep/sdk

**Testnet-Only and Unaudited (v0.1.0)**

TypeScript SDK and CLI for **LatticeKeep** — hybrid post-quantum smart accounts on Stellar Protocol 30 (CAP-87). Implements ML-DSA (FIPS 204) signature creation, Soroban XDR encoding, two-pass resource simulation, and typed contract clients for `mldsa-verifier` and `hybrid-vault`.

## Install

```bash
npm install @latticekeep/sdk
```

**Requirements:** Node.js >= 22.18.0

## Quick Start

### Generate an ML-DSA Keypair

```typescript
import { generateMlDsaKeypair, signMlDsa, verifyMlDsa } from "@latticekeep/sdk";

const keypair = generateMlDsaKeypair("ML-DSA-65");
console.log("Signer ID:", Buffer.from(keypair.publicKeyHash).toString("hex"));

const message = new Uint8Array(32).fill(0x42);
const signature = signMlDsa("ML-DSA-65", keypair.secretKey, message);
const valid = verifyMlDsa("ML-DSA-65", keypair.publicKey, message, signature);
// valid === true
```

### OpenZeppelin External Verifier Payload

Build a payload compatible with the `mldsa-verifier` contract (OpenZeppelin Verifier ABI):

```typescript
import { generateMlDsaKeypair, signMlDsa, buildExternalVerifierPayload } from "@latticekeep/sdk";

const kp = generateMlDsaKeypair("ML-DSA-65");
const msg = new Uint8Array(32); // Soroban signature_payload hash
const sig = signMlDsa("ML-DSA-65", kp.secretKey, msg);

const payload = buildExternalVerifierPayload({
  publicKey: kp.publicKey,
  signature: sig,
});
// payload.keyData  — 32-byte SHA-256 commitment (key_data for verify())
// payload.sigData  — XDR-encoded MlDsaSignatureData (sig_data for verify())
```

### Hybrid Vault — Multi-Signer Auth Entry

```typescript
import {
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
} from "@latticekeep/sdk";

// Each operator signs independently (can be offline / air-gapped):
const edSig = signAuthEntryWithEd25519({ keypair, networkPassphrase, nonce, signatureExpirationLedger, invocation });
const mlSig = signAuthEntryWithMlDsa({ level: "ML-DSA-65", secretKey, publicKey, networkPassphrase, nonce, signatureExpirationLedger, invocation });

// Assembler collects signatures and builds the auth entry:
const authEntry = assembleHybridAuthEntry({
  rootInvocation: invocation,
  vaultAddress: "C...",
  nonce,
  signatureExpirationLedger,
  signatures: [edSig, mlSig], // automatically sorted by signer_id
});
```

### Two-Pass Simulation

Soroban's `simulateTransaction` skips `__check_auth` on unsigned custom-account entries, underestimating ML-DSA CPU costs. The SDK's two-pass simulator handles this:

```typescript
import { simulateHybridTransaction, createRpcServer, SignerKind } from "@latticekeep/sdk";

const result = await simulateHybridTransaction({
  server: createRpcServer(),
  networkPassphrase: "Test SDF Network ; September 2015",
  sourceAccount,
  vaultAddress: "C...",
  operation,
  signerDescriptors: [
    { signerId: edPubKey, kind: SignerKind.Ed25519 },
    { signerId: mldsaKeyHash, kind: SignerKind.MlDsa65 },
  ],
});
// result.metrics.estimatedFeeStroops — accurate fee including ML-DSA verify cost
// result.transaction — ready for fee-payer signing and submission
```

### Typed Contract Clients

```typescript
import { HybridVaultClient, MlDsaVerifierClient, createRpcServer } from "@latticekeep/sdk";

const server = createRpcServer();
const vault = new HybridVaultClient({ contractId: "C...", server, networkPassphrase });
const config = await vault.getConfig(sourceAccount);
const signers = await vault.listSigners(sourceAccount);
```

### Wallet Adapters

```typescript
import { KeypairWalletAdapter, FreighterWalletAdapter } from "@latticekeep/sdk";

// Node.js / CLI / Testnet scripts:
const wallet = KeypairWalletAdapter.fromSecret("S...");

// Browser with Freighter:
const freighter = new FreighterWalletAdapter();
const pubkey = await freighter.getPublicKey();
```

## CLI

```bash
# Generate Ed25519 keypair
latticekeep keygen --kind ed25519

# Generate ML-DSA-65 keypair and save encrypted keystore
LATTICEKEEP_KEYSTORE_PASSWORD=mypass latticekeep keygen --kind mldsa65 --out key.json --password-env LATTICEKEEP_KEYSTORE_PASSWORD

# Inspect keystore (no secrets printed)
latticekeep inspect-key --file key.json

# Sign a 32-byte payload offline
LATTICEKEEP_KEYSTORE_PASSWORD=mypass latticekeep sign-payload --file key.json --password-env LATTICEKEEP_KEYSTORE_PASSWORD --payload-hex 0000...0001

# Query vault config
latticekeep vault-info --vault C...

# Fund Testnet account
latticekeep fund-testnet --account G...
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `STELLAR_RPC_URL` | `https://soroban-testnet.stellar.org` | Soroban RPC endpoint |
| `STELLAR_NETWORK_PASSPHRASE` | `Test SDF Network ; September 2015` | Network passphrase |
| `STELLAR_FRIENDBOT_URL` | `https://friendbot.stellar.org` | Testnet faucet |
| `LATTICEKEEP_VERIFIER_ID` | — | Deployed mldsa-verifier contract ID |
| `LATTICEKEEP_VAULT_ID` | — | Deployed hybrid-vault contract ID |
| `LATTICEKEEP_KEYSTORE_PASSWORD` | — | Keystore passphrase (never hardcoded) |

## Project Structure

```
src/
├── index.ts           # Public API barrel export
├── constants.ts       # Protocol constants, byte sizes
├── errors.ts          # Typed error hierarchy, contract error catalog
├── types.ts           # All TypeScript interfaces and enums
├── crypto/            # ML-DSA, Ed25519, encrypted keystore
├── xdr/               # Soroban XDR codecs for verifier + vault
├── auth/              # Soroban auth preimage, hybrid signer, AuthEntry builder
├── rpc/               # RPC client, Friendbot, two-pass simulator
├── contracts/         # Typed MlDsaVerifierClient, HybridVaultClient
├── wallets/           # Ed25519WalletAdapter, Keypair, Freighter
└── cli/               # Standalone CLI (latticekeep)
```

## Security

See [SECURITY.md](SECURITY.md). Key points:

- **Unaudited** — do not use with real funds
- **`@noble/post-quantum`** — JavaScript ML-DSA, not constant-time, not independently audited
- **No HSM support** — keys are in-process; encrypted keystore protects at rest only
- **Testnet default** — Mainnet operations are refused unless explicitly opted in

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
