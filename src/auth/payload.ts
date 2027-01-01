import { xdr, hash, Address } from "@stellar/stellar-sdk";

export interface SorobanAuthPayloadParams {
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
  /** When set, produces the V2 address-bound preimage (ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS). */
  address?: string;
}

/**
 * Compute the Soroban authorization payload hash for signing.
 *
 * When `address` is supplied the V2 address-bound preimage is used. If the
 * installed XDR implementation lacks V2 support the call throws rather than
 * silently falling back to the legacy V1 preimage—mixing credential versions
 * and preimage types produces signatures the Soroban host will reject.
 *
 * When `address` is omitted the legacy V1 preimage is used.
 */
export function computeSorobanAuthPayloadHash(
  params: SorobanAuthPayloadParams,
): Uint8Array {
  const networkIdHash = hash(Buffer.from(params.networkPassphrase, "utf-8"));
  const nonceXdr = xdr.Int64.fromString(params.nonce.toString());

  if (params.address !== undefined) {
    if (
      typeof xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress !==
      "function"
    ) {
      throw new Error(
        "V2 address-bound authorization preimage is not supported by the installed Stellar SDK. " +
          "Cannot construct the correct hash for address-bound credentials.",
      );
    }

    const preimage =
      xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress(
        new xdr.HashIdPreimageSorobanAuthorizationWithAddress({
          networkId: networkIdHash,
          nonce: nonceXdr,
          signatureExpirationLedger: params.signatureExpirationLedger,
          address: new Address(params.address).toScAddress(),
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
