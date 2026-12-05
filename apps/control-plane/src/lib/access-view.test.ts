import { describe, expect, it } from "vitest";

import {
  ACCESS_FAQ,
  ACCESS_HEADING,
  ACCESS_LEAD,
  ACCESS_STEPS,
  ADMIN_FAQ,
  ADMIN_HEADING,
  ADMIN_LEAD,
  ADMIN_STEPS,
  FIRST_ADMIN_COMMAND,
  FIRST_ADMIN_COMMAND_NOTE,
  FIRST_ADMIN_HEADING,
  FIRST_ADMIN_STEPS,
  type AccessQuestion,
  type AccessStep,
} from "./access-view";

/**
 * The words the public pages use to answer "how do I get an account".
 *
 * The assertion that matters is the first one. Every step was written as two sentences, the first
 * of which is the action, and a card needs a title, so each title is that first sentence with its
 * final period removed. Reassembling the pair and comparing it with the sentence as written is the
 * only thing that proves the split invented nothing and dropped nothing; without it a later edit
 * could quietly reword a title and no test in this repo would notice.
 */

/** The steps as they were written, before the split into title and body. */
const ACCESS_SENTENCES: readonly string[] = [
  "An admin invites you. An admin enters your work email and a role, and gives you a one-time link. They never see your password or your authenticator.",
  "Claim your link. Open the link, choose your own password, and scan the code into an authenticator app on your phone.",
  "Sign in. Email, your password, and the six-digit code from the app. That is the second factor, and you are in.",
  "Start working. Write a rule, watch it compile and get attacked, and open the signed evidence your regulator can verify.",
];

const ADMIN_SENTENCES: readonly string[] = [
  "Open the invite form. On the Team screen, enter the person's work email and pick a role, reviewer or operator. Admin is never invited this way, it is granted later by two admins.",
  "Copy the one-time link. evorra generates it and shows it once, on your screen. It is never stored in readable form and never shown again.",
  "Hand it over yourself. Send the link to the person through your own trusted channel: an internal messenger, in person, or corporate mail outside the contour. They claim it, set their own password and authenticator, and the account appears in the register.",
];

const EVERY_STRING: readonly string[] = [
  ACCESS_HEADING,
  ACCESS_LEAD,
  ADMIN_HEADING,
  ADMIN_LEAD,
  FIRST_ADMIN_HEADING,
  FIRST_ADMIN_COMMAND,
  FIRST_ADMIN_COMMAND_NOTE,
  ...[...ACCESS_STEPS, ...ADMIN_STEPS, ...FIRST_ADMIN_STEPS].flatMap((step) => [
    step.n,
    step.title,
    step.body,
  ]),
  ...[...ACCESS_FAQ, ...ADMIN_FAQ].flatMap((item) => [item.q, item.a]),
];

function steps(group: readonly AccessStep[], sentences: readonly string[]): void {
  expect(group).toHaveLength(sentences.length);
  group.forEach((step, i) => {
    expect(`${step.title}. ${step.body}`).toBe(sentences[i]);
  });
}

describe("the access copy", () => {
  it("splits each step into a title and a body without changing a word", () => {
    steps(ACCESS_STEPS, ACCESS_SENTENCES);
    steps(ADMIN_STEPS, ADMIN_SENTENCES);
  });

  it("numbers the steps in order, from one", () => {
    expect(ACCESS_STEPS.map((step) => step.n)).toEqual(["01", "02", "03", "04"]);
    expect(ADMIN_STEPS.map((step) => step.n)).toEqual(["01", "02", "03"]);
  });

  it("asks the six questions a visitor has and the two an admin has", () => {
    expect(ACCESS_FAQ.map((item) => item.q)).toEqual([
      "How do I create an account?",
      "What is the six-digit code?",
      "I lost my invite link.",
      "Who can make me an admin?",
      "What roles are there?",
      "Are my secrets safe during setup?",
    ]);
    expect(ADMIN_FAQ.map((item) => item.q)).toEqual([
      "Does evorra email the invitation?",
      "Where do I get my invite link?",
    ]);
  });

  it("answers every one of them, in whole sentences", () => {
    const answered: readonly AccessQuestion[] = [...ACCESS_FAQ, ...ADMIN_FAQ];
    for (const item of answered) {
      expect(item.q.length).toBeGreaterThan(0);
      expect(item.a.length).toBeGreaterThan(0);
      expect(item.a.endsWith(".")).toBe(true);
    }
  });

  it("carries no long dash, in any string", () => {
    // The branch before this one cleared em and en dashes out of every user-facing string. This
    // module is data with no prose between the quotes, so the check is exact and cheap here in a
    // way it is not in a `.tsx` full of doc comments.
    for (const text of EVERY_STRING) {
      expect(text).not.toMatch(/[—–]/u);
    }
  });

  it("promises nothing this deployment cannot do", () => {
    const all = EVERY_STRING.join(" ");
    // Operator mode has no self sign-up and no mail server, and the copy exists to say so.
    expect(ACCESS_LEAD).toContain("There is no self sign-up");
    expect(ADMIN_LEAD).toContain("evorra does not send email");
    // `admin` cannot be handed out by an invitation: the schema's own CHECK refuses it.
    expect(all).toContain("Admin is never invited this way");
    expect(all).toContain("four eyes");
  });

  it("says where the chain of invitations starts, as steps somebody can follow", () => {
    /*
     * Without this the block presupposes an admin it never accounts for. Each claim is pinned on
     * its own so a later edit cannot quietly drop one and leave the procedure sounding complete.
     */
    const steps = FIRST_ADMIN_STEPS.map((step) => `${step.title}. ${step.body}`).join(" ");
    expect(FIRST_ADMIN_HEADING).toBe("Where the first admin comes from");
    expect(FIRST_ADMIN_STEPS.map((step) => step.n)).toEqual(["01", "02", "03", "04"]);
    for (const claim of [
      "Nobody invites the first admin",
      "no one to invite from",
      "straight into the register",
      "at install time",
      "operator_accounts",
      "Everyone else is invited",
    ]) {
      expect(steps).toContain(claim);
    }
    for (const step of FIRST_ADMIN_STEPS) {
      expect(Object.isFrozen(step)).toBe(true);
      expect(step.body.length).toBeGreaterThan(0);
    }
  });

  it("prints the command that actually exists, and the variables it actually reads", () => {
    /*
     * Pinned verbatim against `package.json` and `scripts/seed-admin.ts`: the script name, the
     * argument order, and the two variables that script reads. A page that printed a command which
     * does not run would be worse than the paragraph this replaced.
     */
    expect(FIRST_ADMIN_COMMAND).toBe("pnpm seed:admin <email> <password> <base32-totp-seed>");
    expect(FIRST_ADMIN_COMMAND_NOTE).toContain("DATABASE_URL");
    expect(FIRST_ADMIN_COMMAND_NOTE).toContain("MCPSHIELD_OPERATOR_TOTP_KEY");
  });

  it("is frozen, so a screen cannot edit the words it renders", () => {
    for (const table of [ACCESS_STEPS, ADMIN_STEPS, ACCESS_FAQ, ADMIN_FAQ]) {
      expect(Object.isFrozen(table)).toBe(true);
      for (const entry of table) {
        expect(Object.isFrozen(entry)).toBe(true);
      }
    }
  });
});
