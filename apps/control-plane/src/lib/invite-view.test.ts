import { describe, expect, it } from "vitest";

import {
  ADMIN_CHOICE,
  CREATED_EVENT,
  CREATED_HEADING,
  CREATED_NOTE,
  INVITE_HEADING,
  INVITE_LEAD,
  INVITE_TEXT,
  INVITE_TONE,
  inviteLinkFor,
  ROLE_CHOICES,
  type InviteRefusal,
  type InviteState,
} from "./invite-view";

/**
 * What the invite panel says. Pure, so every refusal and the one success can be pinned without a
 * request, a database or an admin.
 */

/** Every code `createInvite` can answer with, written out rather than derived from the table. */
const CODES: readonly InviteRefusal[] = [
  "forbidden",
  "invalid_email",
  "invalid_role",
  "already_member",
  "pending_exists",
  "unavailable",
];

const TOKEN = "a".repeat(43);

describe("the invite copy", () => {
  it("has a sentence and a tone for every refusal, and nothing more", () => {
    expect(Object.keys(INVITE_TEXT).sort()).toEqual([...CODES].sort());
    expect(Object.keys(INVITE_TONE).sort()).toEqual([...CODES].sort());
    for (const code of CODES) {
      expect(INVITE_TEXT[code].length, code).toBeGreaterThan(10);
      expect(["warn", "err"], code).toContain(INVITE_TONE[code]);
    }
  });

  it("says what was not created, so a refusal is never ambiguous about the register", () => {
    for (const code of ["forbidden", "invalid_email", "invalid_role", "unavailable"] as const) {
      expect(INVITE_TEXT[code], code).toContain("Nothing was created");
    }
  });

  it("repeats no value back: the sentences are about the attempt, not its contents", () => {
    for (const code of CODES) {
      expect(INVITE_TEXT[code], code).not.toMatch(
        /@|token|password|secret|seed|scrypt|SELECT|INSERT|MCPSHIELD_/iu,
      );
    }
  });

  it("offers two roles in order and explains the third without a control", () => {
    expect(ROLE_CHOICES.map((choice) => choice.role)).toEqual(["reviewer", "operator"]);
    expect(ROLE_CHOICES[0]?.title).toBe("Reviewer");
    expect(ROLE_CHOICES[1]?.title).toBe("Operator");
    // Admin is explained, never offered: the sentence says who may grant it instead.
    expect(ADMIN_CHOICE.title).toBe("Admin");
    expect(ADMIN_CHOICE.summary).toMatch(/two admins/u);
    expect(ROLE_CHOICES.map((choice) => choice.role)).not.toContain("admin");
  });

  it("promises in the lead exactly what the mechanism delivers", () => {
    expect(INVITE_HEADING).toBe("Invite a member");
    expect(INVITE_LEAD).toMatch(/never see either secret/u);
    expect(CREATED_HEADING).toMatch(/one-time link/u);
    expect(CREATED_NOTE).toMatch(/once/u);
    // The chain record the press appends, named so the screen and the trail agree.
    expect(CREATED_EVENT).toBe("operator_invited");
  });

  it("freezes what it exports, so a screen cannot edit the vocabulary", () => {
    expect(Object.isFrozen(ROLE_CHOICES)).toBe(true);
    expect(Object.isFrozen(ADMIN_CHOICE)).toBe(true);
    for (const choice of ROLE_CHOICES) {
      expect(Object.isFrozen(choice)).toBe(true);
    }
  });
});

describe("the one-time link", () => {
  it("joins a usable origin to the claim path", () => {
    expect(inviteLinkFor("https://console.bank.kz", TOKEN)).toBe(
      `https://console.bank.kz/claim/${TOKEN}`,
    );
    expect(inviteLinkFor("https://console.bank.kz:8443", TOKEN)).toBe(
      `https://console.bank.kz:8443/claim/${TOKEN}`,
    );
    // A console somebody runs locally is the one `http` this accepts.
    expect(inviteLinkFor("http://127.0.0.1:3000", TOKEN)).toBe(
      `http://127.0.0.1:3000/claim/${TOKEN}`,
    );
    expect(inviteLinkFor("http://localhost:3000", TOKEN)).toBe(
      `http://localhost:3000/claim/${TOKEN}`,
    );
  });

  it("falls back to the path for an origin it would not send anybody to", () => {
    // The origin comes from a header. A link an admin copies is a link somebody will type a
    // password into, so anything but a plain https origin (or loopback) loses its host.
    const refused: readonly unknown[] = [
      "http://console.bank.kz",
      "https://user:pass@console.bank.kz",
      "https://console.bank.kz/path",
      "https://console.bank.kz?next=x",
      "https://console.bank.kz#x",
      "https://console.bank.kz:0",
      "https://",
      "https://-bad.example",
      "javascript:alert(1)",
      "//evil.example",
      "console.bank.kz",
      "",
      undefined,
      null,
      42,
      {},
    ];
    for (const [index, origin] of refused.entries()) {
      expect(inviteLinkFor(origin, TOKEN), `origin ${String(index)}`).toBe(`/claim/${TOKEN}`);
    }
  });

  it("answers nothing for anything that is not a token this console issues", () => {
    const refused: readonly unknown[] = [
      "",
      "short",
      "a".repeat(42),
      "a".repeat(44),
      `${"a".repeat(42)}+`,
      `${"a".repeat(42)}/`,
      `${"a".repeat(42)}=`,
      "../../etc/passwd",
      undefined,
      null,
      {},
    ];
    for (const [index, token] of refused.entries()) {
      expect(inviteLinkFor("https://console.bank.kz", token), `token ${String(index)}`).toBe("");
    }
  });

  it("is case tolerant about the origin's host and never about the token", () => {
    expect(inviteLinkFor("HTTPS://Console.Bank.KZ", TOKEN)).toBe(
      `HTTPS://Console.Bank.KZ/claim/${TOKEN}`,
    );
    const mixed = `${"aA".repeat(21)}b`;
    expect(inviteLinkFor("https://x.example", mixed)).toBe(`https://x.example/claim/${mixed}`);
  });
});

describe("the created state", () => {
  it("carries the link, the address and the instant, and no secret of the account", () => {
    // There is no secret of the account to carry: the invitee chooses both of theirs later.
    const state: InviteState = {
      status: "created",
      link: `https://console.bank.kz/claim/${TOKEN}`,
      sub: "new.joiner@bank.example",
      expiresAt: "2026-12-12T09:14:03.000Z",
    };
    expect(Object.keys(state).sort()).toEqual(["expiresAt", "link", "status", "sub"]);
    expect(JSON.stringify(state)).not.toMatch(/password|scrypt|secret|seed/iu);
  });
});
