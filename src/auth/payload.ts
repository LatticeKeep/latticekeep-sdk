import { xdr, hash } from "@stellar/stellar-sdk";

export interface SorobanAuthPayloadParams {
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
}

export function computeSorobanAuthPayloadHash(
  params: SorobanAuthPayloadParams,
): Uint8Array {
  const networkIdHash = hash(Buffer.from(params.networkPassphrase, "utf-8"));

  const preimage =
    xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
      new xdr.HashIdPreimageSorobanAuthorization({
        networkId: networkIdHash,
        nonce: xdr.Int64.fromString(params.nonce.toString()),
        signatureExpirationLedger: params.signatureExpirationLedger,
        invocation: params.invocation,
      }),
    );

  return hash(preimage.toXDR());
}
