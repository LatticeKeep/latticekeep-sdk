import { xdr, hash, Address } from "@stellar/stellar-sdk";

export interface SorobanAuthPayloadParams {
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
  address?: string;
}

export function computeSorobanAuthPayloadHash(
  params: SorobanAuthPayloadParams,
): Uint8Array {
  const networkIdHash = hash(Buffer.from(params.networkPassphrase, "utf-8"));
  const nonceXdr = xdr.Int64.fromString(params.nonce.toString());

  const useV2 =
    params.address &&
    typeof xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress ===
      "function";

  if (useV2) {
    const preimage =
      xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress(
        new xdr.HashIdPreimageSorobanAuthorizationWithAddress({
          networkId: networkIdHash,
          nonce: nonceXdr,
          signatureExpirationLedger: params.signatureExpirationLedger,
          address: new Address(params.address!).toScAddress(),
          invocation: params.invocation,
        }),
      );
    return hash(preimage.toXDR());
  }

  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
    new xdr.HashIdPreimageSorobanAuthorization({
      networkId: networkIdHash,
      nonce: nonceXdr,
      signatureExpirationLedger: params.signatureExpirationLedger,
      invocation: params.invocation,
    }),
  );

  return hash(preimage.toXDR());
}
