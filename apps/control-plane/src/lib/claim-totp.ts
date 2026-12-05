import {
  generateTotpSecret,
  type IdentitySigner,
  type IdentityVerifier,
} from "@mcpshield/identity";
import { z } from "zod";

import { openEnvelope, sealEnvelope } from "./signed-envelope";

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
 * Signed with the operator session key under a domain prefix of its own, so an OAuth transient
 * cannot be presented here and this cannot be presented there. The session key rather than the
 * evidence key: nothing here is evidence for a regulator, and the login path must not hold the
 * key that signs passports.
 */

export const CLAIM_TOTP_DOMAIN = "evorra-control-plane/claim-totp-v1\n";

/** One form, filled once. Long enough to read a seed into an authenticator, not longer. */
export const CLAIM_TOTP_WINDOW_MS = 900_000;

/** Base32, the alphabet and the length `generateTotpSecret` produces for a 160-bit seed. */
const SECRET_BASE32 = /^[A-Z2-7]{32}$/;
const HEX_64 = /^[0-9a-f]{64}$/;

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

const claimTotpSchema: z.ZodType<ClaimTotpPayload> = z.strictObject({
  sub: z.string().min(1).max(256),
  tokenHash: z.string().regex(HEX_64),
  secret: z.string().regex(SECRET_BASE32),
  exp: z.int().min(1).max(8_640_000_000_000_000),
});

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

const NOT_MINTED: MintedClaimTotp = Object.freeze({ ok: false });

/**
 * A fresh seed and the envelope that will prove it was ours. Refuses rather than throws: a seed
 * of the wrong shape, an address or token hash that could not have come from an invitation, or an
 * instant that is not one, means no enrolment — not an enrolment nobody can verify.
 */
export function mintClaimTotpEnvelope(input: MintClaimTotpInput): MintedClaimTotp {
  // The clock too, not only the expiry it produces: an envelope minted at the epoch expires
  // fifteen minutes after the epoch, so it is one that can never verify, and minting it would
  // hand the claim page an enrolment that is certain to fail later rather than now.
  if (!Number.isSafeInteger(input.now) || input.now <= 0) {
    return NOT_MINTED;
  }
  const secret =
    input.random === undefined ? generateTotpSecret() : generateTotpSecret(input.random);
  const payload: ClaimTotpPayload = {
    sub: input.sub,
    tokenHash: input.tokenHash,
    secret,
    exp: input.now + CLAIM_TOTP_WINDOW_MS,
  };
  if (!claimTotpSchema.safeParse(payload).success) {
    return NOT_MINTED;
  }
  try {
    return Object.freeze({
      ok: true,
      secret,
      envelope: sealEnvelope(CLAIM_TOTP_DOMAIN, payload, input.signer),
    });
  } catch {
    return NOT_MINTED;
  }
}

export type VerifyClaimTotpInput = {
  readonly expectedSub: string;
  readonly expectedTokenHash: string;
  readonly now: number;
  readonly verifier: IdentityVerifier;
};

export type VerifiedClaimTotp =
  { readonly ok: true; readonly secret: string } | { readonly ok: false };

const NOT_VERIFIED: VerifiedClaimTotp = Object.freeze({ ok: false });

/**
 * The seed this deployment issued for this invitation, or nothing.
 *
 * One refusal for every reason: not ours, out of its window, or minted for a different
 * invitation. The claimant learns only that they must start again, which is all they can act on.
 */
export function verifyClaimTotpEnvelope(
  envelope: unknown,
  input: VerifyClaimTotpInput,
): VerifiedClaimTotp {
  const opened = openEnvelope(CLAIM_TOTP_DOMAIN, envelope, input.verifier, claimTotpSchema);
  if (
    !opened.ok ||
    opened.payload.exp <= input.now ||
    opened.payload.sub !== input.expectedSub ||
    opened.payload.tokenHash !== input.expectedTokenHash
  ) {
    return NOT_VERIFIED;
  }
  return Object.freeze({ ok: true, secret: opened.payload.secret });
}
