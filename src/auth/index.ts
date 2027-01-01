export {
  computeSorobanAuthPayloadHash,
} from "./payload.js";
export type { SorobanAuthPayloadParams } from "./payload.js";

export {
  signAuthEntryWithEd25519,
  signAuthEntryWithMlDsa,
  assembleHybridAuthEntry,
  createDummyHybridSignatures,
  buildUnsignedAuthEntry,
} from "./hybrid-signer.js";
export type {
  Ed25519SignAuthParams,
  MlDsaSignAuthParams,
  AssembleHybridAuthEntryParams,
  BuildUnsignedAuthEntryParams,
  DummySignerDescriptor,
} from "./hybrid-signer.js";
