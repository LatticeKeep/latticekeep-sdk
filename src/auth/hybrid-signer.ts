import { xdr, Address } from "@stellar/stellar-sdk";
import type { Keypair } from "@stellar/stellar-sdk";
import type { MlDsaLevel } from "../constants.js";
import {
  DEFAULT_VERIFIER_CONTEXT,
  MLDSA_SIG_LENGTHS,
  ED25519_SIG_LENGTH,
} from "../constants.js";
import { SignerKind } from "../types.js";
import type { SignerSignatureInput } from "../types.js";
import { signEd25519 } from "../crypto/ed25519.js";
import { signMlDsa, computeMlDsaKeyHash } from "../crypto/mldsa.js";
import { encodeMlDsaSignatureData } from "../xdr/verifier-codec.js";
import { encodeHybridSignatures } from "../xdr/vault-codec.js";
import { computeSorobanAuthPayloadHash } from "./payload.js";
import type { SorobanAuthPayloadParams } from "./payload.js";

export interface Ed25519SignAuthParams {
  keypair: Keypair;
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
  address?: string;
}

export function signAuthEntryWithEd25519(
  params: Ed25519SignAuthParams,
): SignerSignatureInput {
  const payload32 = computeSorobanAuthPayloadHash({
    networkPassphrase: params.networkPassphrase,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.invocation,
    address: params.address,
  });

  const sig = signEd25519(params.keypair, payload32);
  const signerId = Uint8Array.from(params.keypair.rawPublicKey());

  return { signerId, sigData: sig };
}

export interface MlDsaSignAuthParams {
  level: MlDsaLevel;
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
  context?: string;
  address?: string;
}

export function signAuthEntryWithMlDsa(
  params: MlDsaSignAuthParams,
): SignerSignatureInput {
  const payload32 = computeSorobanAuthPayloadHash({
    networkPassphrase: params.networkPassphrase,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.invocation,
    address: params.address,
  });

  const ctx = params.context ?? DEFAULT_VERIFIER_CONTEXT;
  const rawSig = signMlDsa(params.level, params.secretKey, payload32, {
    context: ctx,
  });

  const sigData = encodeMlDsaSignatureData(params.publicKey, rawSig);
  const signerId = computeMlDsaKeyHash(params.publicKey);

  return { signerId, sigData };
}

export interface AssembleHybridAuthEntryParams {
  rootInvocation: xdr.SorobanAuthorizedInvocation;
  vaultAddress: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  signatures: SignerSignatureInput[];
}

export function assembleHybridAuthEntry(
  params: AssembleHybridAuthEntryParams,
): xdr.SorobanAuthorizationEntry {
  const sortedSigsScVal = encodeHybridSignatures(params.signatures);

  const addrCreds = new xdr.SorobanAddressCredentials({
    address: new Address(params.vaultAddress).toScAddress(),
    nonce: xdr.Int64.fromString(params.nonce.toString()),
    signatureExpirationLedger: params.signatureExpirationLedger,
    signature: sortedSigsScVal,
  });

  // Use V2 credentials if available (Protocol 30+), fallback to V1
  const credentials =
    typeof xdr.SorobanCredentials.sorobanCredentialsAddressV2 === "function"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(addrCreds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(addrCreds);

  return new xdr.SorobanAuthorizationEntry({
    credentials,
    rootInvocation: params.rootInvocation,
  });
}

export interface DummySignerDescriptor {
  signerId: Uint8Array;
  kind: SignerKind;
}

function signerKindToLevel(kind: SignerKind): MlDsaLevel {
  switch (kind) {
    case SignerKind.MlDsa44:
      return "ML-DSA-44";
    case SignerKind.MlDsa65:
      return "ML-DSA-65";
    case SignerKind.MlDsa87:
      return "ML-DSA-87";
    default:
      throw new Error(`Cannot convert SignerKind ${kind} to MlDsaLevel`);
  }
}

export function createDummyHybridSignatures(
  signerDescriptors: DummySignerDescriptor[],
): SignerSignatureInput[] {
  return signerDescriptors.map((desc) => {
    if (desc.kind === SignerKind.Ed25519) {
      return {
        signerId: desc.signerId,
        sigData: new Uint8Array(ED25519_SIG_LENGTH),
      };
    }

    const level = signerKindToLevel(desc.kind);
    const sigLength = MLDSA_SIG_LENGTHS[level];
    const pkLength =
      desc.kind === SignerKind.MlDsa44
        ? 1312
        : desc.kind === SignerKind.MlDsa65
          ? 1952
          : 2592;

    const dummyPk = new Uint8Array(pkLength);
    const dummySig = new Uint8Array(sigLength);
    const dummySigData = encodeMlDsaSignatureData(dummyPk, dummySig);

    return {
      signerId: desc.signerId,
      sigData: dummySigData,
    };
  });
}

/**
 * Parameters for building an unsigned authorization entry.
 *
 * The `networkPassphrase` is required so the returned payload hash is bound to
 * the correct network. The credential version (V1 or V2) is chosen
 * automatically using the same logic as `assembleHybridAuthEntry()`, ensuring
 * the preimage type matches the credential type the Soroban host will verify.
 */
export interface BuildUnsignedAuthEntryParams {
  rootInvocation: xdr.SorobanAuthorizedInvocation;
  vaultAddress: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  /** Required. The network passphrase for the target Soroban network. */
  networkPassphrase: string;
}

export function buildUnsignedAuthEntry(params: BuildUnsignedAuthEntryParams): {
  authEntry: xdr.SorobanAuthorizationEntry;
  payloadParams: SorobanAuthPayloadParams;
} {
  if (!params.networkPassphrase || !params.networkPassphrase.trim()) {
    throw new Error(
      "networkPassphrase is required and must not be empty. " +
        "Pass the correct network passphrase (e.g. Networks.TESTNET) to ensure " +
        "the authorization payload is bound to the intended network.",
    );
  }

  const emptySignatures = xdr.ScVal.scvVec([]);

  const addrCreds = new xdr.SorobanAddressCredentials({
    address: new Address(params.vaultAddress).toScAddress(),
    nonce: xdr.Int64.fromString(params.nonce.toString()),
    signatureExpirationLedger: params.signatureExpirationLedger,
    signature: emptySignatures,
  });

  const useV2 =
    typeof xdr.SorobanCredentials.sorobanCredentialsAddressV2 === "function";

  const credentials = useV2
    ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(addrCreds)
    : xdr.SorobanCredentials.sorobanCredentialsAddress(addrCreds);

  const authEntry = new xdr.SorobanAuthorizationEntry({
    credentials,
    rootInvocation: params.rootInvocation,
  });

  const payloadParams: SorobanAuthPayloadParams = {
    networkPassphrase: params.networkPassphrase,
    nonce: params.nonce,
    signatureExpirationLedger: params.signatureExpirationLedger,
    invocation: params.rootInvocation,
    ...(useV2 ? { address: params.vaultAddress } : {}),
  };

  return { authEntry, payloadParams };
}
