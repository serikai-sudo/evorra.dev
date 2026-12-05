import { describe, expect, it } from "vitest";

import {
  CLAIM_FOOTER,
  CLAIM_HEADING,
  CLAIM_IDLE,
  CLAIM_LEAD,
  CLAIM_TEXT,
  CLAIM_TONE,
  claimPageView,
  groupedSeed,
  QR_LABEL,
  roleLabel,
  SEED_LEAD,
  SEED_LEAD_TEXT_ONLY,
  TERMINAL_COPY,
  type ClaimRefusal,
} from "./claim-view";
import type { PendingInvite } from "./invite-link";
import type { QrMatrix } from "./qr-view";

/**
 * What the claim page shows. Pure, so the three states and every refusal can be pinned without a
 * register, an envelope or a browser.
 */

/** Every code the page can show, written out rather than derived from the table it checks. */
const CODES: readonly ClaimRefusal[] = [
  "password_mismatch",
  "invalid_or_expired",
  "invalid_enrollment",
  "totp_mismatch",
  "weak_password",
  "already_member",
  "already_claimed",
  "unavailable",
];

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

const INVITE: PendingInvite = Object.freeze({
  sub: "new.joiner@bank.example",
  roles: Object.freeze(["operator" as const]),
  tokenHash: "b".repeat(64),
});

const URI = `otpauth://totp/evorra:new.joiner%40bank.example?secret=${SEED}&issuer=evorra&algorithm=SHA1&digits=6&period=30`;

/**
 * A stand-in matrix. Not a real symbol and not meant to be: the view neither reads it nor checks
 * it, so what these cases can say about it is that it arrives unchanged and that nothing secret
 * rides along with it. The encoder is checked in `qr-encode.test.ts`, and the square it draws is
 * decoded back out in `qr-roundtrip.test.ts`.
 */
const MATRIX: QrMatrix = Object.freeze({ size: 3, rows: Object.freeze(["101", "010", "101"]) });

const ENROLMENT = Object.freeze({
  secret: SEED,
  envelope: "payload.signature",
  uri: URI,
  qr: MATRIX,
});

/** The same render on a deployment where the encoder refused: key and link, no square. */
const ENROLMENT_NO_QR = Object.freeze({ ...ENROLMENT, qr: undefined });

describe("the claim copy", () => {
  it("has a sentence and a tone for every refusal, and nothing more", () => {
    expect(Object.keys(CLAIM_TEXT).sort()).toEqual([...CODES].sort());
    expect(Object.keys(CLAIM_TONE).sort()).toEqual([...CODES].sort());
    for (const code of CODES) {
      expect(CLAIM_TEXT[code].length, code).toBeGreaterThan(10);
      expect(["warn", "err"], code).toContain(CLAIM_TONE[code]);
    }
  });

  it("gives a spent link the same sentence the page does, so the two cannot disagree", () => {
    expect(CLAIM_TEXT.invalid_or_expired).toBe(TERMINAL_COPY);
  });

  it("tells somebody whose enrolment window closed what to do, because the key changes", () => {
    // The key is only offered for fifteen minutes and is bound to this one invitation, so a form
    // left open past that needs the page again — and a different key with it.
    expect(CLAIM_TEXT.invalid_enrollment).toMatch(/[Rr]eload/u);
    expect(CLAIM_TONE.invalid_enrollment).toBe("warn");
  });

  it("repeats no value back", () => {
    for (const code of CODES) {
      expect(CLAIM_TEXT[code], code).not.toMatch(
        /@bank|GEZD|scrypt|SELECT|INSERT|MCPSHIELD_|envelope|base32/iu,
      );
    }
  });

  it("says in the lead and the footer what the mechanism actually guarantees", () => {
    expect(CLAIM_HEADING).toBe("Set up your account");
    expect(CLAIM_LEAD).toMatch(/Only you will know them/u);
    expect(CLAIM_FOOTER).toMatch(/never sees your password/u);
    expect(CLAIM_FOOTER).toMatch(/operator_activated/u);
  });

  it("offers each way of adding the key, and promises no square it did not draw", () => {
    // With a square the camera comes first, because it is the way nobody mistypes a key, and both
    // written forms stay as the fallback.
    expect(SEED_LEAD).toMatch(/[Ss]can/u);
    expect(SEED_LEAD).toMatch(/type the key in/u);
    expect(SEED_LEAD).toMatch(/setup link/u);
    // Without one it names only what is on the screen. The sentence this replaced promised "a
    // scannable square in a later version of this console", which is what this step made false.
    expect(SEED_LEAD_TEXT_ONLY).not.toMatch(/scan|square|camera|later version/iu);
    expect(SEED_LEAD_TEXT_ONLY).toMatch(/typing it in/u);
    expect(SEED_LEAD_TEXT_ONLY).toMatch(/setup link/u);
  });

  it("names the square for a reader who cannot see it, without reading a secret aloud", () => {
    // An accessible name is read out in rooms with other people in them, so it says where the key
    // is in words rather than being the key.
    expect(QR_LABEL).toMatch(/written out below/u);
    expect(QR_LABEL).not.toMatch(/GEZD|otpauth|secret=/u);
  });

  it("starts idle", () => {
    expect(CLAIM_IDLE).toEqual({ status: "idle" });
    expect(Object.isFrozen(CLAIM_IDLE)).toBe(true);
  });
});

describe("the key as it is shown", () => {
  it("groups it in fours, which is how it is typed in", () => {
    expect(groupedSeed(SEED)).toBe("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ");
    // The groups are presentation only: the copy button gets the key itself.
    expect(groupedSeed(SEED).replace(/ /gu, "")).toBe(SEED);
  });

  it("does not choke on a short or empty key", () => {
    expect(groupedSeed("")).toBe("");
    expect(groupedSeed("AB")).toBe("AB");
    expect(groupedSeed("ABCDE")).toBe("ABCD E");
  });
});

describe("the role an invitation carries", () => {
  it("names the strongest, because naming the weaker would understate it", () => {
    expect(roleLabel(["reviewer"])).toBe("Reviewer");
    expect(roleLabel(["operator"])).toBe("Operator");
    expect(roleLabel(["reviewer", "operator"])).toBe("Operator");
    expect(roleLabel(["operator", "reviewer"])).toBe("Operator");
  });

  it("answers a dash for a row that names none", () => {
    expect(roleLabel([])).toBe("—");
  });
});

describe("the page's decision", () => {
  it("shows the form when the keys, the invitation and the enrolment are all there", () => {
    const view = claimPageView({
      keysConfigured: true,
      invite: INVITE,
      enrolment: ENROLMENT,
    });
    expect(view).toEqual({
      kind: "form",
      sub: "new.joiner@bank.example",
      role: "Operator",
      secret: SEED,
      grouped: "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
      uri: URI,
      envelope: "payload.signature",
      qr: MATRIX,
    });
    expect(Object.isFrozen(view)).toBe(true);
  });

  it("shows the form without a square when the encoder refused, rather than no form", () => {
    // The square is a convenience; the envelope is what makes the form able to succeed. Losing the
    // first must not cost the second.
    const view = claimPageView({
      keysConfigured: true,
      invite: INVITE,
      enrolment: ENROLMENT_NO_QR,
    });
    expect(view.kind).toBe("form");
    expect(view).toMatchObject({ secret: SEED, uri: URI, qr: undefined });
  });

  it("says the deployment is not set up before it looks at the link", () => {
    // A form that cannot succeed must not collect a password, and without the operator keys
    // nothing submitted here could be verified.
    for (const invite of [undefined, INVITE]) {
      expect(claimPageView({ keysConfigured: false, invite, enrolment: ENROLMENT })).toEqual({
        kind: "keys_not_set",
      });
    }
  });

  it("is terminal for no invitation, and for an enrolment this console could not mint", () => {
    expect(
      claimPageView({ keysConfigured: true, invite: undefined, enrolment: undefined }),
    ).toEqual({ kind: "terminal" });
    // The envelope is what proves at submit time that the key came from here. Without one the
    // form could not succeed, so it is not shown at all.
    expect(claimPageView({ keysConfigured: true, invite: INVITE, enrolment: undefined })).toEqual({
      kind: "terminal",
    });
  });

  it("is deterministic and carries no token hash onto the screen", () => {
    const first = claimPageView({ keysConfigured: true, invite: INVITE, enrolment: ENROLMENT });
    const second = claimPageView({ keysConfigured: true, invite: INVITE, enrolment: ENROLMENT });
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
    // The hash identifies the invitation to the register; the visitor has no use for it, and the
    // square encodes the setup link and nothing else.
    expect(JSON.stringify(first)).not.toContain(INVITE.tokenHash);
  });
});
