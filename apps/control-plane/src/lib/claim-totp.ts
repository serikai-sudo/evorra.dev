import type { IdentitySigner, IdentityVerifier } from "@mcpshield/identity";

import { TOTP_ENROLMENT_WINDOW_MS, totpEnrolment } from "./totp-enrolment";

/**
 * The authenticator enrolment of an invitation claim, carried between two requests.
 *
 * The claim page has to show a seed, and the person has to type a code from it before the account
 * exists — so the seed must survive from the page that showed it to the submission that proves it
 * works, and it cannot be in a database row, because the account it belongs to has not been
 * created. Keeping it server-side in memory would not survive a second process; putting it in the
 * form unsigned would let the claimant choose their own seed, which is only a problem in that it
 * is then not evidence of anything. So it travels in a signed envelope, and the signature is what
 * makes the submitted code mean "the authenticator holds the seed this deployment issued".
 *
 * **Bound to one invitation, by both halves.** The payload names the invited address and the hash
 * of the token, and `verifyClaimTotpEnvelope` is given what it must match. Without the token hash
 * an envelope would transfer between two invitations for the same address; without the address it
 * would not say whose account it enrols. Fifteen minutes, because this is one form filled once.
 *
 * The envelope itself (seed, window, refusals) is `./totp-enrolment`, shared with the founder
 * seat; this module is the claim's instance of it, bound by the field `tokenHash`.
 *
 * Signed with the operator session key under a domain prefix of its own, so an OAuth transient
 * cannot be presented here and this cannot be presented there. The session key rather than the
 * evidence key: nothing here is evidence for a regulator, and the login path must not hold the
 * key that signs passports.
 */

export const CLAIM_TOTP_DOMAIN = "evorra-control-plane/claim-totp-v1\n";

/** One form, filled once. Long enough to read a seed into an authenticator, not longer. */
export const CLAIM_TOTP_WINDOW_MS = TOTP_ENROLMENT_WINDOW_MS;

const HEX_64 = /^[0-9a-f]{64}$/;

const enrolment = totpEnrolment({
  domain: CLAIM_TOTP_DOMAIN,
  bindingKey: "tokenHash",
  bindingPattern: HEX_64,
});

export type ClaimTotpPayload = {
  /** The invited address, canonical, as the invitation holds it. */
  readonly sub: string;
  /** Hex SHA-256 of the one-time token: which invitation this enrolment belongs to. */
  readonly tokenHash: string;
  /** The base32 seed being enrolled. */
  readonly secret: string;
  /** Unix milliseconds. */
  readonly exp: number;
};

export type MintClaimTotpInput = {
  readonly sub: string;
  readonly tokenHash: string;
  readonly now: number;
  readonly signer: IdentitySigner;
  /** Injected so a claim is reproducible under test; production passes `randomBytes`. */
  readonly random?: (bytes: number) => Uint8Array;
};

export type MintedClaimTotp =
  | { readonly ok: true; readonly secret: string; readonly envelope: string }
  | { readonly ok: false };

/** A fresh seed and the envelope that will prove it was ours, or no enrolment at all. */
export function mintClaimTotpEnvelope(input: MintClaimTotpInput): MintedClaimTotp {
  return enrolment.mint({
    sub: input.sub,
    binding: input.tokenHash,
    now: input.now,
    signer: input.signer,
    ...(input.random === undefined ? {} : { random: input.random }),
  });
}

export type VerifyClaimTotpInput = {
  readonly expectedSub: string;
  readonly expectedTokenHash: string;
  readonly now: number;
  readonly verifier: IdentityVerifier;
};

export type VerifiedClaimTotp =
  { readonly ok: true; readonly secret: string } | { readonly ok: false };

/** The seed this deployment issued for this invitation, or nothing, one refusal for every reason. */
export function verifyClaimTotpEnvelope(
  envelope: unknown,
  input: VerifyClaimTotpInput,
): VerifiedClaimTotp {
  return enrolment.verify(envelope, {
    expectedSub: input.expectedSub,
    expectedBinding: input.expectedTokenHash,
    now: input.now,
    verifier: input.verifier,
  });
}
