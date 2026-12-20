import {
  generateTotpSecret,
  type IdentitySigner,
  type IdentityVerifier,
} from "@mcpshield/identity";
import { z } from "zod";

import { openEnvelope, sealEnvelope } from "./signed-envelope";

/**
 * An authenticator enrolment carried between two requests, for any flow that creates an account.
 *
 * The page has to show a seed, and the person has to type a code from it before the account
 * exists, so the seed must survive from the page that showed it to the submission that proves it
 * works. It cannot be in a database row (the account has not been created), keeping it in process
 * memory would not survive a second process, and an unsigned form field would let the person choose
 * their own seed. So it travels in a signed envelope, and the signature is what makes the submitted
 * code mean "the authenticator holds the seed this deployment issued".
 *
 * Two flows use this: an invitation claim (`./claim-totp`, bound to the invitation's token hash)
 * and the founder seat (`./founder-seat`, bound to the application). What differs between them is
 * the domain prefix and the name and shape of the one field that says which thing the enrolment
 * belongs to; everything else, the seed, the window, the address binding and the refusals, lives
 * here once. Each envelope is bound to the address it enrols **and** to its thing, so it neither
 * transfers between two things for one address nor says nothing about whose account it is.
 *
 * Signed with the operator session key under the flow's own domain prefix, so an envelope minted
 * for one flow cannot be presented at another.
 */

/** One form, filled once. Long enough to read a seed into an authenticator, not longer. */
export const TOTP_ENROLMENT_WINDOW_MS = 900_000;

/** Base32, the alphabet and the length `generateTotpSecret` produces for a 160-bit seed. */
const SECRET_BASE32 = /^[A-Z2-7]{32}$/;
const MAX_INSTANT = 8_640_000_000_000_000;

export type TotpEnrolmentSpec = {
  /** The domain prefix the envelope is signed under, unique to the flow. */
  readonly domain: string;
  /** The payload key that names the thing the enrolment belongs to. */
  readonly bindingKey: string;
  /** The exact shape that key's value takes. */
  readonly bindingPattern: RegExp;
};

export type MintTotpEnrolmentInput = {
  /** The address being enrolled, canonical. */
  readonly sub: string;
  /** What the enrolment belongs to: a token hash, an application id. */
  readonly binding: string;
  readonly now: number;
  readonly signer: IdentitySigner;
  /** Injected so an enrolment is reproducible under test; production passes `randomBytes`. */
  readonly random?: (bytes: number) => Uint8Array;
};

export type MintedTotpEnrolment =
  | { readonly ok: true; readonly secret: string; readonly envelope: string }
  | { readonly ok: false };

export type VerifyTotpEnrolmentInput = {
  readonly expectedSub: string;
  readonly expectedBinding: string;
  readonly now: number;
  readonly verifier: IdentityVerifier;
};

export type VerifiedTotpEnrolment =
  { readonly ok: true; readonly secret: string } | { readonly ok: false };

export type TotpEnrolment = {
  readonly mint: (input: MintTotpEnrolmentInput) => MintedTotpEnrolment;
  readonly verify: (envelope: unknown, input: VerifyTotpEnrolmentInput) => VerifiedTotpEnrolment;
};

const NOT_MINTED: MintedTotpEnrolment = Object.freeze({ ok: false });
const NOT_VERIFIED: VerifiedTotpEnrolment = Object.freeze({ ok: false });

export function totpEnrolment(spec: TotpEnrolmentSpec): TotpEnrolment {
  const schema = z.strictObject({
    sub: z.string().min(1).max(256),
    [spec.bindingKey]: z.string().regex(spec.bindingPattern),
    secret: z.string().regex(SECRET_BASE32),
    exp: z.int().min(1).max(MAX_INSTANT),
  });

  /**
   * A fresh seed and the envelope that will prove it was ours. Refuses rather than throws: a seed
   * of the wrong shape, an address or binding that could not have come from the flow, or an
   * instant that is not one, means no enrolment — not an enrolment nobody can verify. The clock
   * too, not only the expiry it produces: an envelope minted at the epoch can never verify.
   */
  function mint(input: MintTotpEnrolmentInput): MintedTotpEnrolment {
    if (!Number.isSafeInteger(input.now) || input.now <= 0) {
      return NOT_MINTED;
    }
    const secret =
      input.random === undefined ? generateTotpSecret() : generateTotpSecret(input.random);
    const payload = {
      sub: input.sub,
      [spec.bindingKey]: input.binding,
      secret,
      exp: input.now + TOTP_ENROLMENT_WINDOW_MS,
    };
    if (!schema.safeParse(payload).success) {
      return NOT_MINTED;
    }
    try {
      return Object.freeze({
        ok: true,
        secret,
        envelope: sealEnvelope(spec.domain, payload, input.signer),
      });
    } catch {
      return NOT_MINTED;
    }
  }

  /**
   * The seed this deployment issued for this address and this thing, or nothing. One refusal for
   * every reason: not ours, out of its window, or minted for something else. The person learns
   * only that they must start again, which is all they can act on.
   */
  function verify(envelope: unknown, input: VerifyTotpEnrolmentInput): VerifiedTotpEnrolment {
    const opened = openEnvelope(spec.domain, envelope, input.verifier, schema);
    if (!opened.ok) {
      return NOT_VERIFIED;
    }
    const { sub, secret, exp } = opened.payload;
    const binding = opened.payload[spec.bindingKey];
    if (
      typeof exp !== "number" ||
      exp <= input.now ||
      sub !== input.expectedSub ||
      binding !== input.expectedBinding ||
      typeof secret !== "string"
    ) {
      return NOT_VERIFIED;
    }
    return Object.freeze({ ok: true, secret });
  }

  return Object.freeze({ mint, verify });
}
