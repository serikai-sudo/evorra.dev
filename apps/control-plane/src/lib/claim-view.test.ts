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
  roleLabel,
  SEED_LEAD,
  TERMINAL_COPY,
  type ClaimRefusal,
} from "./claim-view";
import type { PendingInvite } from "./invite-link";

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

const ENROLMENT = Object.freeze({ secret: SEED, envelope: "payload.signature", uri: URI });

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
    // No scannable square yet, and the screen says so rather than leaving a gap.
    expect(SEED_LEAD).toMatch(/scannable square/u);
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
    });
    expect(Object.isFrozen(view)).toBe(true);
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
    // The hash identifies the invitation to the register; the visitor has no use for it.
    expect(JSON.stringify(first)).not.toContain(INVITE.tokenHash);
  });
});
