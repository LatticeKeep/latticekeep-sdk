# @latticekeep/sdk

[![CI](https://github.com/LatticeKeep/latticekeep-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LatticeKeep/latticekeep-sdk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

TypeScript SDK and CLI for **LatticeKeep** — hybrid post-quantum smart accounts on Stellar Protocol 30 (CAP-87). Implements ML-DSA (FIPS 204) signature creation, Soroban XDR encoding, two-pass resource simulation with Protocol 30 V1/V2 credentials, and typed contract clients for `mldsa-verifier` and `hybrid-vault`.

**[Live App](https://latticekeep-app-gamma.vercel.app)** · **[Docs Portal](https://latticekeep-docs.vercel.app)** · **[SDK API Reference](https://latticekeep-docs.vercel.app/api/)** · **[Contracts Repo](https://github.com/LatticeKeep/latticekeep-contracts)** · **[App Repo](https://github.com/LatticeKeep/latticekeep-app)**

---

## Architecture

```mermaid
graph TD
    subgraph "TypeScript SDK (this repo)"
        C[crypto/ — ML-DSA keygen, Ed25519, encrypted keystore]
        X[xdr/ — Soroban XDR codecs for verifier + vault]
        AU[auth/ — Soroban auth preimage V1/V2, hybrid signer]
        R[rpc/ — RPC client, Friendbot, two-pass simulator]
        CL[contracts/ — MlDsaVerifierClient, HybridVaultClient]
        W[wallets/ — Keypair, Freighter adapters]
        CLI[cli/ — latticekeep CLI]
    end
    subgraph Soroban
        HV[hybrid-vault]
        MV[mldsa-verifier]
    end

    AU -->|XDR auth entries| HV
    R -->|simulateTransaction| HV
    CL -->|typed calls| HV
    HV -->|cross-contract| MV
```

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
import {
  generateMlDsaKeypair,
  signMlDsa,
  buildExternalVerifierPayload,
} from "@latticekeep/sdk";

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

### Encrypted Keystore

```typescript
import {
  generateMlDsaKeypair,
  encryptKeystore,
  decryptKeystore,
} from "@latticekeep/sdk";

const kp = generateMlDsaKeypair("ML-DSA-65");
const encrypted = await encryptKeystore(kp, "my-passphrase");
// encrypted is a JSON-serializable object safe to write to disk

const restored = await decryptKeystore(encrypted, "my-passphrase");
// restored.secretKey === kp.secretKey
```

### Hybrid Vault — Multi-Signer Auth Entry (Protocol 30 V2 Credentials)

```typescript
import {
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
} from "@latticekeep/sdk";

// Each operator signs independently (can be offline / air-gapped):
const edSig = signAuthEntryWithEd25519({
  keypair,
  networkPassphrase,
  nonce,
  signatureExpirationLedger,
  invocation,
  address: vaultContractId, // Protocol 30 V2 address-bound credential
});
const mlSig = signAuthEntryWithMlDsa({
  level: "ML-DSA-65",
  secretKey,
  publicKey,
  networkPassphrase,
  nonce,
  signatureExpirationLedger,
  invocation,
  address: vaultContractId,
});

// Assembler collects signatures and builds the auth entry:
const authEntry = assembleHybridAuthEntry({
  rootInvocation: invocation,
  vaultAddress: "C...",
  nonce,
  signatureExpirationLedger,
  signatures: [edSig, mlSig], // automatically sorted by signer_id
});
// Uses sorobanCredentialsAddressV2 on Protocol 30, falls back to V1
```

### Two-Pass Simulation

Soroban's `simulateTransaction` skips `__check_auth` on unsigned custom-account entries, underestimating ML-DSA CPU costs. The SDK's two-pass simulator handles this:

1. **Pass 1 (recording)**: simulates the transaction to discover authorization requirements.
2. **Pass 2**: rebuilds the transaction with hybrid auth entries and simulates again — in _enforcing_ mode when real signatures are supplied, or _recording_ mode with placeholders for preview estimation.

```typescript
import {
  simulateHybridTransaction,
  createRpcServer,
  SignerKind,
} from "@latticekeep/sdk";

// Preview estimation with placeholder signatures (recording mode).
// __check_auth is NOT executed — resource metrics reflect the recording
// simulation only and do not include custom authorization verification costs.
const preview = await simulateHybridTransaction({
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
// preview.authChecksEnforced === false
// preview.metrics — recording-mode resource estimates (excludes ML-DSA verify cost)

// Full validation with real signatures (enforcing mode).
// Real signatures must be generated over the correct authorization payload
// using signAuthEntryWithEd25519() and signAuthEntryWithMlDsa().
// The RPC validates the contract's __check_auth, so the returned metrics
// include the actual ML-DSA verification cost.
const validated = await simulateHybridTransaction({
  server: createRpcServer(),
  networkPassphrase: "Test SDF Network ; September 2015",
  sourceAccount,
  vaultAddress: "C...",
  operation,
  signerDescriptors,
  signatures: realSignatures, // cryptographically valid signatures trigger enforcing mode
});
// validated.authChecksEnforced === true
// validated.metrics — enforcing-mode measurements including __check_auth cost
// validated.transaction — assembled transaction for fee-payer signing and submission

// Fee breakdown (all values in stroops, using bigint for precision):
// validated.metrics.minResourceFeeStroops — Soroban resource fee (CPU, I/O, events)
// validated.metrics.inclusionFeeStroops   — network inclusion fee (base fee per op)
// validated.metrics.totalFeeStroops       — sum of the above, matches assembled tx.fee
// validated.metrics.estimatedFeeStroops   — DEPRECATED alias for minResourceFeeStroops
```

### SAC Transfer & Governance Signing

```typescript
import { HybridVaultClient, createRpcServer } from "@latticekeep/sdk";

const server = createRpcServer();
const vault = new HybridVaultClient({
  contractId: "C...",
  server,
  networkPassphrase,
});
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

---

## CLI

The `latticekeep` CLI provides offline key management and signing:

```bash
# Generate Ed25519 keypair
latticekeep keygen --kind ed25519

# Generate ML-DSA-65 keypair and save encrypted keystore
LATTICEKEEP_KEYSTORE_PASSWORD=mypass latticekeep keygen \
  --kind mldsa65 --out key.json --password-env LATTICEKEEP_KEYSTORE_PASSWORD

# Inspect keystore (no secrets printed)
latticekeep inspect-key --file key.json

# Sign a 32-byte payload offline
LATTICEKEEP_KEYSTORE_PASSWORD=mypass latticekeep sign-payload \
  --file key.json --password-env LATTICEKEEP_KEYSTORE_PASSWORD \
  --payload-hex 0000...0001

# Query vault config from Soroban RPC
latticekeep vault-info --vault C...

# Fund Testnet account via Friendbot
latticekeep fund-testnet --account G...
```

| Command                                              | Description                                           |
| ---------------------------------------------------- | ----------------------------------------------------- |
| `keygen --kind ed25519\|mldsa44\|mldsa65\|mldsa87`   | Generate keypair, optionally write encrypted keystore |
| `sign-payload --file <keystore> --payload-hex <hex>` | Sign 32-byte hash offline with keystore key           |
| `inspect-key --file <keystore>`                      | Print public key info (no secrets)                    |
| `vault-info --vault <C...>`                          | Query vault config and signers from RPC               |
| `fund-testnet --account <G...>`                      | Fund a Testnet account via Friendbot                  |

---

## Environment Variables

| Variable                        | Default                               | Purpose                               |
| ------------------------------- | ------------------------------------- | ------------------------------------- |
| `STELLAR_RPC_URL`               | `https://soroban-testnet.stellar.org` | Soroban RPC endpoint                  |
| `STELLAR_NETWORK_PASSPHRASE`    | `Test SDF Network ; September 2015`   | Network passphrase                    |
| `STELLAR_FRIENDBOT_URL`         | `https://friendbot.stellar.org`       | Testnet faucet                        |
| `LATTICEKEEP_VERIFIER_ID`       | —                                     | Deployed mldsa-verifier contract ID   |
| `LATTICEKEEP_VAULT_ID`          | —                                     | Deployed hybrid-vault contract ID     |
| `LATTICEKEEP_KEYSTORE_PASSWORD` | —                                     | Keystore passphrase (never hardcoded) |

## Test & Build

```bash
npm run typecheck   # TypeScript strict checking
npm run lint        # ESLint
npm test            # 213 tests (Vitest) — keygen, XDR, signing, auth V1/V2, vectors, simulator
npm run build       # tsup production build
npm run docs:build  # TypeDoc API reference → docs-site/
```

Test vector parity: ML-DSA test vectors match the Rust contract vectors in `latticekeep-contracts/vectors/`.

## Project Structure

```
src/
├── index.ts           # Public API barrel export
├── constants.ts       # Protocol constants, byte sizes
├── errors.ts          # Typed error hierarchy, contract error catalog
├── types.ts           # All TypeScript interfaces and enums
├── crypto/            # ML-DSA, Ed25519, encrypted keystore
├── xdr/               # Soroban XDR codecs for verifier + vault
├── auth/              # Soroban auth preimage V1/V2, hybrid signer, AuthEntry builder
├── rpc/               # RPC client, Friendbot, two-pass simulator
├── contracts/         # Typed MlDsaVerifierClient, HybridVaultClient
├── wallets/           # Ed25519WalletAdapter, Keypair, Freighter
└── cli/               # Standalone CLI (latticekeep)
```

## Security

See [SECURITY.md](SECURITY.md) for the security policy, threat model, and vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Maintainer & Contact

- **Maintainer:** [@Mayorjeff](https://github.com/Mayorjeff)
- **Issues & Discussions:** [GitHub Issues](https://github.com/LatticeKeep/latticekeep-sdk/issues)
- **Security Reports:** [Private Vulnerability Reporting](https://github.com/LatticeKeep/latticekeep-sdk/security/advisories/new) — see [SECURITY.md](SECURITY.md)

## License

MIT
