export class LatticeKeepError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LatticeKeepError";
  }
}

export class MlDsaCryptoError extends LatticeKeepError {
  constructor(message: string) {
    super(message);
    this.name = "MlDsaCryptoError";
  }
}

export class KeystoreError extends LatticeKeepError {
  constructor(message: string) {
    super(message);
    this.name = "KeystoreError";
  }
}

export class XdrCodecError extends LatticeKeepError {
  constructor(message: string) {
    super(message);
    this.name = "XdrCodecError";
  }
}

export class DuplicateSignerError extends LatticeKeepError {
  constructor(signerIdHex: string) {
    super(`Duplicate signer_id detected: ${signerIdHex}`);
    this.name = "DuplicateSignerError";
  }
}

export class SimulationError extends LatticeKeepError {
  readonly contractErrorCode: number | undefined;
  readonly contractErrorName: string | undefined;

  constructor(
    message: string,
    contractErrorCode?: number,
    contractErrorName?: string,
  ) {
    super(message);
    this.name = "SimulationError";
    this.contractErrorCode = contractErrorCode;
    this.contractErrorName = contractErrorName;
  }
}

export class RpcError extends LatticeKeepError {
  constructor(message: string) {
    super(message);
    this.name = "RpcError";
  }
}

export class WalletError extends LatticeKeepError {
  constructor(message: string) {
    super(message);
    this.name = "WalletError";
  }
}

export class MainnetRefusedError extends LatticeKeepError {
  constructor() {
    super(
      "Mainnet operations are not supported in v0.1 — contracts and dependencies are unaudited. Use Stellar Testnet only.",
    );
    this.name = "MainnetRefusedError";
  }
}

const VERIFIER_ERRORS: Record<number, string> = {
  1001: "InvalidContextLength",
  1002: "NotInitialized",
  1003: "InvalidKeyDataLength",
  1004: "MalformedSignatureData",
  1005: "InvalidKeyOrSignatureLength",
};

const VAULT_ERRORS: Record<number, string> = {
  2001: "AlreadyInitialized",
  2002: "NotInitialized",
  2003: "EmptySigners",
  2004: "DuplicateSignerInInit",
  2005: "MlDsaThresholdExceedsSingerCount",
  2006: "Ed25519ThresholdExceedsSignerCount",
  2007: "ZeroThreshold",
  2008: "InvalidGuardianDelay",
  2009: "TooManyInitialPolicies",
  2010: "TooManyInitialAllowlistEntries",
  2011: "MaxSignersReached",
  2101: "UnknownSigner",
  2102: "DuplicateOrUnsortedSigner",
  2103: "InsufficientEd25519Threshold",
  2104: "InsufficientMlDsaThreshold",
  2105: "MlDsaKindMismatch",
  2106: "RoleMismatch",
  2107: "MissingMlDsaGuardian",
  2108: "UnauthorizedContext",
  2109: "MixedContextTier",
  2110: "InvalidTransferAmount",
  2111: "InvalidEdSignature",
  2201: "AssetNotConfigured",
  2202: "SpendingLimitExceeded",
  2203: "DestinationNotAllowlisted",
  2204: "WindowOverflow",
  2205: "InvalidPolicyLimit",
  2206: "InvalidWindowLedgers",
  2207: "AssetAlreadyConfigured",
  2208: "AssetNotFound",
  2301: "ProposalNotFound",
  2302: "ProposalNotPending",
  2303: "TimelockNotElapsed",
  2304: "ProposalExpired",
  2305: "RecoveryDisabled",
  2306: "SignerLockoutPrevented",
  2307: "RecoveryNotFound",
};

export const CONTRACT_ERRORS: Record<number, string> = {
  ...VERIFIER_ERRORS,
  ...VAULT_ERRORS,
};

export interface ContractErrorInfo {
  code: number;
  name: string;
  source: "verifier" | "vault";
}

export function parseContractError(
  code: number,
): ContractErrorInfo | undefined {
  const name = CONTRACT_ERRORS[code];
  if (!name) return undefined;
  const source = code < 2000 ? "verifier" : "vault";
  return { code, name, source } as ContractErrorInfo;
}

export class LatticeKeepContractError extends LatticeKeepError {
  readonly code: number;
  readonly contractErrorName: string;
  readonly source: "verifier" | "vault";

  constructor(code: number) {
    const info = parseContractError(code);
    const name = info?.name ?? `UnknownError(${code})`;
    const src = info?.source ?? (code < 2000 ? "verifier" : "vault");
    super(`${src} contract error ${code}: ${name}`);
    this.name = "LatticeKeepContractError";
    this.code = code;
    this.contractErrorName = CONTRACT_ERRORS[code] ?? `Unknown(${code})`;
    this.source = src;
  }
}
