# Contributing to @latticekeep/sdk

Thank you for your interest in contributing to LatticeKeep!

## Development Setup

```bash
# Prerequisites: Node.js >= 22.18.0
git clone https://github.com/LatticeKeep/latticekeep-sdk.git
cd latticekeep-sdk
npm install
```

## Development Workflow

```bash
# Type-check
npm run typecheck

# Lint
npm run lint
npm run lint:fix  # auto-fix

# Test
npm test
npm run test:watch  # watch mode

# Build
npm run build

# Generate docs
npm run docs:build

# Format
npm run format
npm run format:check
```

## Before Submitting a PR

All of these must pass:

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

## Commit Convention

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): concise imperative description
```

Types: `feat`, `fix`, `test`, `docs`, `chore`, `ci`, `refactor`

Scopes: `sdk`, `crypto`, `xdr`, `auth`, `rpc`, `contracts`, `wallets`, `cli`

## Code Style

- Strict TypeScript — no `any`, no `@ts-ignore`
- Zero placeholders or TODO stubs in production code
- Tests use real cryptographic operations, no mocked crypto
- All public APIs must have TypeDoc-compatible JSDoc

## Testing

- `test/vectors-parity.test.ts` — cross-runtime ML-DSA vector parity with `latticekeep-contracts`
- `test/crypto.test.ts` — ML-DSA and Ed25519 keygen/sign/verify
- `test/keystore.test.ts` — encrypted keystore roundtrip
- `test/xdr-codec.test.ts` — XDR codec roundtrip for all vault types
- `test/auth-and-sorting.test.ts` — Soroban auth preimage and signer sorting
- `test/wallets.test.ts` — wallet adapter unit tests
- `test/simulator.test.ts` — RPC client and dummy signature tests

## Security

See [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
