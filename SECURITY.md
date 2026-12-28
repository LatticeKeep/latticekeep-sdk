# Security Policy — @latticekeep/sdk

## Status

This SDK and the companion Soroban smart contracts (`latticekeep-contracts`) are currently deployed on the Stellar Testnet (Protocol 30 / CAP-87). Neither has undergone a third-party security audit.

## Cryptographic Dependencies

### ML-DSA (FIPS 204) — `@noble/post-quantum`

- **ML-DSA signing and verification** are provided by [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (`ml_dsa44`, `ml_dsa65`, `ml_dsa87`).
- `@noble/post-quantum` is a **JavaScript implementation** that is **not constant-time** and has **not been independently audited** as of this writing. It is suitable for prototyping, Testnet experimentation, and non-custodial developer tooling — not for production custody of significant value.
- Key generation, signing, and verification occur in-process in the JavaScript runtime (Node.js or browser). There is **no HSM or hardware-backed key isolation**.

### Key Storage

This SDK provides three key management postures:

1. **Ephemeral local keys** — generated in memory, discarded at process exit. Suitable for Testnet scripts and unit tests.
2. **Password-encrypted keystore export** — ML-DSA secret keys encrypted with PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM, exported as JSON files. Protects at rest against casual access; not a substitute for HSM or hardware wallets.
3. **Offline air-gapped CLI signing** — the `latticekeep sign-payload` command reads an encrypted keystore and a hex-encoded 32-byte payload, outputting a JSON signature without network access. Designed for multi-operator workflows where signing machines are physically isolated.

### Ed25519

Ed25519 operations use `@stellar/stellar-sdk`'s built-in `Keypair` class, which wraps `tweetnacl`.

## Responsible Disclosure

If you discover a security vulnerability in this SDK or its smart contracts, please report it privately:

- Use [GitHub Private Vulnerability Reporting](https://github.com/LatticeKeep/latticekeep-sdk/security/advisories/new) to file a confidential advisory.
- Do **not** open a public issue for security vulnerabilities.

**Maintainer:** [@Mayorjeff](https://github.com/Mayorjeff)

We will acknowledge receipt within 48 hours and aim to publish a fix within 7 days for critical issues.

## Scope

This policy covers:
- `@latticekeep/sdk` (this package)
- `latticekeep-contracts` (the Soroban smart contracts)
- The `latticekeep` CLI

Out of scope:
- Vulnerabilities in upstream dependencies (`@noble/post-quantum`, `@stellar/stellar-sdk`, Node.js) — report those to their respective maintainers.
- Social engineering, phishing, or denial-of-service attacks against infrastructure.
