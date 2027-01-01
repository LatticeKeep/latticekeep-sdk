import { xdr, nativeToScVal, scValToNative } from "@stellar/stellar-sdk";
import { XdrCodecError } from "../errors.js";
import type { MlDsaSignatureData } from "../types.js";
import { computeMlDsaKeyHash } from "../crypto/mldsa.js";

export function scvSymbol(s: string): xdr.ScVal {
  return nativeToScVal(s, { type: "symbol" });
}

export function scvBytes(b: Uint8Array): xdr.ScVal {
  return nativeToScVal(Buffer.from(b), { type: "bytes" });
}

export function scvU32(n: number): xdr.ScVal {
  return nativeToScVal(n, { type: "u32" });
}

export function scvI128(n: bigint): xdr.ScVal {
  return nativeToScVal(n, { type: "i128" });
}

export function scvU64(n: bigint): xdr.ScVal {
  return nativeToScVal(Number(n), { type: "u64" });
}

export function scvBool(b: boolean): xdr.ScVal {
  return nativeToScVal(b, { type: "bool" });
}

export function scvMap(entries: Array<[string, xdr.ScVal]>): xdr.ScVal {
  const sorted = [...entries].sort(([a], [b]) => a.localeCompare(b));
  return xdr.ScVal.scvMap(
    sorted.map(
      ([key, val]) => new xdr.ScMapEntry({ key: scvSymbol(key), val }),
    ),
  );
}

export function nativeMap(val: xdr.ScVal): Record<string, unknown> {
  const native = scValToNative(val) as unknown;
  if (typeof native !== "object" || native === null) {
    throw new XdrCodecError("Expected map ScVal");
  }
  return native as Record<string, unknown>;
}

export function nativeVec(val: xdr.ScVal): unknown[] {
  const native = scValToNative(val) as unknown;
  if (!Array.isArray(native)) {
    throw new XdrCodecError("Expected vec ScVal");
  }
  return native;
}

export function encodeMlDsaSignatureData(
  publicKey: Uint8Array,
  signature: Uint8Array,
): Uint8Array {
  const map = scvMap([
    ["public_key", scvBytes(publicKey)],
    ["signature", scvBytes(signature)],
  ]);
  return map.toXDR();
}

export function decodeMlDsaSignatureData(
  xdrBytes: Uint8Array,
): MlDsaSignatureData {
  let scVal: xdr.ScVal;
  try {
    scVal = xdr.ScVal.fromXDR(Buffer.from(xdrBytes));
  } catch {
    throw new XdrCodecError("Failed to decode MlDsaSignatureData XDR");
  }

  const native = nativeMap(scVal);
  const publicKey = native["public_key"];
  const signature = native["signature"];

  if (
    !(publicKey instanceof Uint8Array) ||
    !(signature instanceof Uint8Array)
  ) {
    throw new XdrCodecError(
      "MlDsaSignatureData missing public_key or signature field",
    );
  }

  return { publicKey, signature };
}

export interface ExternalVerifierPayload {
  keyData: Uint8Array;
  sigData: Uint8Array;
  keyDataScVal: xdr.ScVal;
  sigDataScVal: xdr.ScVal;
}

export function buildExternalVerifierPayload(params: {
  publicKey: Uint8Array;
  signature: Uint8Array;
}): ExternalVerifierPayload {
  const keyData = computeMlDsaKeyHash(params.publicKey);
  const sigData = encodeMlDsaSignatureData(params.publicKey, params.signature);

  return {
    keyData,
    sigData,
    keyDataScVal: scvBytes(keyData),
    sigDataScVal: scvBytes(sigData),
  };
}
