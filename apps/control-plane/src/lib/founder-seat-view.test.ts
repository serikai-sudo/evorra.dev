import { describe, expect, it } from "vitest";

import { DEFAULT_FOUNDER_WINDOW_MS, readFounderWindowMs } from "@/env";

import {
  FOUNDER_FOOTER,
  FOUNDER_HEADING,
  FOUNDER_IDLE,
  FOUNDER_LEAD,
  FOUNDER_PENDING,
  FOUNDER_SUBMIT,
  FOUNDER_TAIL,
  FOUNDER_TEXT,
  FOUNDER_TONE,
  founderProblem,
  SEAT_DISABLED_NOTE,
  SEAT_TAKEN_NOTE,
  SEAT_UNAVAILABLE_NOTE,
  SEAT_WINDOW_CLOSED_NOTE,
  type FounderRefusal,
} from "./founder-seat-view";
import { READY_TAIL } from "./apply-status-view";

/**
 * The founder seat's words and its one setting.
 *
 * The tables are pinned exhaustively against the writer's refusal codes, so a code the writer
 * gains cannot reach the form without a sentence; the window reader is pinned at both edges and
 * on its fail-closed reading of a value that is set but unreadable.
 */

const REFUSALS: readonly FounderRefusal[] = [
  "invalid_link",
  "not_available",
  "expired",
  "invalid_enrollment",
  "totp_mismatch",
  "weak_password",
  "password_mismatch",
  "account_exists",
  "unavailable",
];

const SENTENCES = [
  FOUNDER_HEADING,
  FOUNDER_LEAD,
  FOUNDER_TAIL,
  FOUNDER_FOOTER,
  FOUNDER_SUBMIT,
  FOUNDER_PENDING,
  SEAT_TAKEN_NOTE,
  SEAT_WINDOW_CLOSED_NOTE,
  SEAT_DISABLED_NOTE,
  SEAT_UNAVAILABLE_NOTE,
  READY_TAIL,
  ...Object.values(FOUNDER_TEXT),
];

describe("the founder seat copy", () => {
  it("has a sentence and a tone for every refusal and nothing else", () => {
    expect(Object.keys(FOUNDER_TEXT).sort()).toEqual([...REFUSALS].sort());
    expect(Object.keys(FOUNDER_TONE).sort()).toEqual([...REFUSALS].sort());
    for (const code of REFUSALS) {
      expect(founderProblem({ status: "refused", code })).toEqual({
        tone: FOUNDER_TONE[code],
        text: FOUNDER_TEXT[code],
      });
    }
    expect(founderProblem(FOUNDER_IDLE)).toBeUndefined();
  });

  it("says nothing was created wherever nothing was", () => {
    for (const code of ["not_available", "expired", "unavailable"] as const) {
      expect(FOUNDER_TEXT[code]).toContain("Nothing was created.");
    }
  });

  it("no longer promises an invitation nobody sends", () => {
    for (const sentence of SENTENCES) {
      expect(sentence).not.toMatch(/separate one-time invitation|you will receive/iu);
    }
    expect(READY_TAIL).toContain("set up from this page");
  });

  it("is written without a long dash and names no address or workspace", () => {
    for (const sentence of SENTENCES) {
      expect(sentence).not.toContain("\u2014");
      expect(sentence).not.toMatch(/@|evorra\.dev\//u);
    }
  });

  it("is frozen", () => {
    expect(Object.isFrozen(FOUNDER_TEXT)).toBe(true);
    expect(Object.isFrozen(FOUNDER_TONE)).toBe(true);
    expect(Object.isFrozen(FOUNDER_IDLE)).toBe(true);
  });
});

describe("readFounderWindowMs", () => {
  it("is absent when unset or empty, and the default is seven days", () => {
    expect(readFounderWindowMs({})).toEqual({ kind: "absent" });
    expect(readFounderWindowMs({ MCPSHIELD_FOUNDER_WINDOW_MS: "" })).toEqual({ kind: "absent" });
    expect(DEFAULT_FOUNDER_WINDOW_MS).toBe(7 * 24 * 3_600_000);
  });

  it("reads the window at both edges", () => {
    for (const value of [3_600_000, 86_400_000, 7_776_000_000]) {
      expect(readFounderWindowMs({ MCPSHIELD_FOUNDER_WINDOW_MS: String(value) })).toEqual({
        kind: "present",
        value,
      });
    }
  });

  it("is invalid, never the default, for anything else", () => {
    for (const raw of ["3599999", "7776000001", "-1", "1e9", "7d", " 3600000", "0x100000", "abc"]) {
      expect(readFounderWindowMs({ MCPSHIELD_FOUNDER_WINDOW_MS: raw }), raw).toEqual({
        kind: "invalid",
      });
    }
  });
});
