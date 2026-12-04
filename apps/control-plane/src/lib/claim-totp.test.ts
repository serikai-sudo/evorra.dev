import { createIdentityKeyPairFromKeys, type IdentityVerifier } from "@mcpshield/identity";
import { canonicalJson } from "@mcpshield/security-ir";
import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  CLAIM_TOTP_DOMAIN,
  CLAIM_TOTP_WINDOW_MS,
  mintClaimTotpEnvelope,
  verifyClaimTotpEnvelope,
} from "./claim-totp";
import { sealTransient, TRANSIENT_DOMAIN } from "./google-oauth";
import { b64url, sealEnvelope } from "./signed-envelope";

/**
 * The enrolment envelope of an invitation claim.
 *
 * What is pinned: a seed survives the round trip; it is bound to *both* halves of the invitation
 * it was minted for, so an envelope cannot be carried to another; it lapses; and it cannot be
 * confused with the other envelope this console mints, in either direction.
 */

const SUB = "new@bank.example";
const OTHER_SUB = "other@bank.example";
const TOKEN_HASH = createHash("sha256").update("token-one", "ascii").digest("hex");
const OTHER_TOKEN_HASH = createHash("sha256").update("token-two", "ascii").digest("hex");
const NOW = 1_700_000_000_000;

function keyPair(): {
  readonly signer: Parameters<typeof sealEnvelope>[2];
  readonly verifier: IdentityVerifier;
} {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const keys = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
  if (!keys.ok) {
    throw new Error(keys.code);
  }
  return { signer: keys.signer, verifier: keys.verifier };
}

/** A fixed source, so a minted seed is the same seed every run. */
function fixedRandom(byte: number): (bytes: number) => Uint8Array {
  return (bytes) => new Uint8Array(bytes).fill(byte);
}

function mint(
  signer: Parameters<typeof sealEnvelope>[2],
  overrides: { readonly sub?: string; readonly tokenHash?: string; readonly now?: number } = {},
): { readonly secret: string; readonly envelope: string } {
  const minted = mintClaimTotpEnvelope({
    sub: overrides.sub ?? SUB,
    tokenHash: overrides.tokenHash ?? TOKEN_HASH,
    now: overrides.now ?? NOW,
    signer,
    random: fixedRandom(7),
  });
  if (!minted.ok) {
    throw new Error("not minted");
  }
  return { secret: minted.secret, envelope: minted.envelope };
}

describe("claim enrolment envelope", () => {
  it("round trips the seed it issued", () => {
    const { signer, verifier } = keyPair();
    const minted = mint(signer);
    expect(minted.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(
      verifyClaimTotpEnvelope(minted.envelope, {
        expectedSub: SUB,
        expectedTokenHash: TOKEN_HASH,
        now: NOW,
        verifier,
      }),
    ).toEqual({ ok: true, secret: minted.secret });
  });

  it("is bound to the address and refuses another invitation's", () => {
    const { signer, verifier } = keyPair();
    const minted = mint(signer);
    expect(
      verifyClaimTotpEnvelope(minted.envelope, {
        expectedSub: OTHER_SUB,
        expectedTokenHash: TOKEN_HASH,
        now: NOW,
        verifier,
      }),
    ).toEqual({ ok: false });
  });

  it("is bound to the token, so it cannot move between invitations for one address", () => {
    const { signer, verifier } = keyPair();
    // Two invitations, same address — a lapsed one superseded by a new one. The envelope minted
    // for the first must not enrol the second: otherwise whoever held the old link could choose
    // the seed for the new one.
    const first = mint(signer, { tokenHash: TOKEN_HASH });
    expect(
      verifyClaimTotpEnvelope(first.envelope, {
        expectedSub: SUB,
        expectedTokenHash: OTHER_TOKEN_HASH,
        now: NOW,
        verifier,
      }),
    ).toEqual({ ok: false });
  });

  it("lapses at the end of its window", () => {
    const { signer, verifier } = keyPair();
    const minted = mint(signer);
    const at = (now: number): boolean =>
      verifyClaimTotpEnvelope(minted.envelope, {
        expectedSub: SUB,
        expectedTokenHash: TOKEN_HASH,
        now,
        verifier,
      }).ok;
    expect(at(NOW + CLAIM_TOTP_WINDOW_MS - 1)).toBe(true);
    expect(at(NOW + CLAIM_TOTP_WINDOW_MS)).toBe(false);
    expect(at(NOW + CLAIM_TOTP_WINDOW_MS + 1)).toBe(false);
  });

  it("refuses a tampered payload and another deployment's key", () => {
    const mine = keyPair();
    const theirs = keyPair();
    const minted = mint(mine.signer);
    const check = (envelope: string, verifier: IdentityVerifier): boolean =>
      verifyClaimTotpEnvelope(envelope, {
        expectedSub: SUB,
        expectedTokenHash: TOKEN_HASH,
        now: NOW,
        verifier,
      }).ok;
    expect(check(minted.envelope, theirs.verifier)).toBe(false);

    // A claimant choosing their own seed, signature kept: the body no longer verifies.
    const signature = minted.envelope.split(".")[1] ?? "";
    const chosen = canonicalJson({
      exp: NOW + CLAIM_TOTP_WINDOW_MS,
      secret: "A".repeat(32),
      sub: SUB,
      tokenHash: TOKEN_HASH,
    });
    expect(check(`${b64url(Buffer.from(chosen, "utf8"))}.${signature}`, mine.verifier)).toBe(false);

    // And signed by this deployment's key, but as the *other* kind of envelope.
    const asTransient = sealEnvelope(
      TRANSIENT_DOMAIN,
      { exp: NOW + CLAIM_TOTP_WINDOW_MS, secret: "A".repeat(32), sub: SUB, tokenHash: TOKEN_HASH },
      mine.signer,
    );
    expect(check(asTransient, mine.verifier)).toBe(false);
  });

  it("cannot be confused with the OAuth transient, in either direction", () => {
    const { signer, verifier } = keyPair();
    const transient = sealTransient(
      { state: "s".repeat(43), verifier: "v".repeat(43), exp: NOW + 1_000 },
      signer,
    );
    expect(
      verifyClaimTotpEnvelope(transient, {
        expectedSub: SUB,
        expectedTokenHash: TOKEN_HASH,
        now: NOW,
        verifier,
      }),
    ).toEqual({ ok: false });
    // The two domains are prefix-free of one another, so neither signature can stand in for the
    // other even over an identical body.
    expect(CLAIM_TOTP_DOMAIN.startsWith(TRANSIENT_DOMAIN)).toBe(false);
    expect(TRANSIENT_DOMAIN.startsWith(CLAIM_TOTP_DOMAIN)).toBe(false);
  });

  it("refuses rather than throws on anything that is not an envelope", () => {
    const { verifier } = keyPair();
    const cases: readonly unknown[] = [undefined, null, 0, "", "a.b", {}, [], "x".repeat(2_000)];
    for (const [index, envelope] of cases.entries()) {
      expect(
        verifyClaimTotpEnvelope(envelope, {
          expectedSub: SUB,
          expectedTokenHash: TOKEN_HASH,
          now: NOW,
          verifier,
        }),
        `case ${String(index)}`,
      ).toEqual({ ok: false });
    }
  });

  it("mints nothing it could not verify", () => {
    const { signer } = keyPair();
    // An address, a token hash or an instant that could not have come from an invitation.
    expect(mintClaimTotpEnvelope({ sub: "", tokenHash: TOKEN_HASH, now: NOW, signer }).ok).toBe(
      false,
    );
    expect(mintClaimTotpEnvelope({ sub: SUB, tokenHash: "nope", now: NOW, signer }).ok).toBe(false);
    expect(
      mintClaimTotpEnvelope({ sub: SUB, tokenHash: TOKEN_HASH.toUpperCase(), now: NOW, signer }).ok,
    ).toBe(false);
    expect(mintClaimTotpEnvelope({ sub: SUB, tokenHash: TOKEN_HASH, now: 0, signer }).ok).toBe(
      false,
    );
    // A random source that answers with the wrong amount cannot produce a 160-bit seed.
    expect(
      mintClaimTotpEnvelope({
        sub: SUB,
        tokenHash: TOKEN_HASH,
        now: NOW,
        signer,
        random: () => new Uint8Array(4),
      }).ok,
    ).toBe(false);
    // A signer that fails is not an enrolment nobody can verify.
    const broken = {
      algorithm: "ed25519" as const,
      keyId: "k",
      sign: (): Uint8Array => {
        throw new Error("hsm down");
      },
    };
    expect(
      mintClaimTotpEnvelope({ sub: SUB, tokenHash: TOKEN_HASH, now: NOW, signer: broken }).ok,
    ).toBe(false);
  });

  it("accepts only the literal true, and drains a rejected answer", async () => {
    const { signer } = keyPair();
    const minted = mint(signer);
    const check = (verify: () => boolean): boolean =>
      verifyClaimTotpEnvelope(minted.envelope, {
        expectedSub: SUB,
        expectedTokenHash: TOKEN_HASH,
        now: NOW,
        verifier: { algorithm: "ed25519", keyId: "k", verify },
      }).ok;
    const answers: readonly unknown[] = [1, "true", {}, [], "1", 0, null, undefined, Number.NaN];
    for (const [index, answer] of answers.entries()) {
      expect(
        check(() => answer as boolean),
        `answer ${String(index)}`,
      ).toBe(false);
    }

    const seen: string[] = [];
    const listener = (reason: unknown): void => {
      seen.push(String(reason));
    };
    process.on("unhandledRejection", listener);
    try {
      expect(
        check(() => Promise.reject(new Error("verifier-rejection")) as unknown as boolean),
      ).toBe(false);
      void Promise.reject(new Error("control-rejection"));
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      process.off("unhandledRejection", listener);
    }
    expect(seen.some((reason) => reason.includes("control-rejection"))).toBe(true);
    expect(seen.some((reason) => reason.includes("verifier-rejection"))).toBe(false);
  });

  it("is deterministic given its clock and its random source", () => {
    const { signer } = keyPair();
    const first = mint(signer);
    for (let index = 0; index < 10; index += 1) {
      expect(mint(signer)).toEqual(first);
    }
    // A different source is a different seed, which is the only reason to inject one.
    const minted = mintClaimTotpEnvelope({
      sub: SUB,
      tokenHash: TOKEN_HASH,
      now: NOW,
      signer,
      random: fixedRandom(9),
    });
    expect(minted.ok && minted.secret !== first.secret).toBe(true);
  });

  it("puts no secret in the envelope's plain text", () => {
    const { signer } = keyPair();
    const minted = mint(signer);
    // The seed is inside the signed body, which is base64url — so it must not be readable as
    // text, and the envelope must not contain the address either.
    expect(minted.envelope).not.toContain(minted.secret);
    expect(minted.envelope).not.toContain(SUB);
    expect(minted.envelope).not.toContain(TOKEN_HASH);
  });
});
