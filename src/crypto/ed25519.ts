import { Keypair, StrKey } from "@stellar/stellar-sdk";

export function generateEd25519Keypair(): Keypair {
  return Keypair.random();
}

export function ed25519FromSecret(secret: string): Keypair {
  return Keypair.fromSecret(secret);
}

export function ed25519PublicKeyBytes(publicKey: string): Uint8Array {
  return StrKey.decodeEd25519PublicKey(publicKey);
}

export function signEd25519(
  keypair: Keypair,
  payload32: Uint8Array,
): Uint8Array {
  if (payload32.length !== 32) {
    throw new Error(
      `Ed25519 payload must be exactly 32 bytes, got ${payload32.length}`,
    );
  }
  return keypair.sign(Buffer.from(payload32));
}

export function verifyEd25519(
  pubKey32: Uint8Array,
  payload32: Uint8Array,
  sig64: Uint8Array,
): boolean {
  if (pubKey32.length !== 32) return false;
  if (sig64.length !== 64) return false;
  try {
    const strkey = StrKey.encodeEd25519PublicKey(Buffer.from(pubKey32));
    const pk = Keypair.fromPublicKey(strkey);
    return pk.verify(Buffer.from(payload32), Buffer.from(sig64));
  } catch {
    return false;
  }
}
