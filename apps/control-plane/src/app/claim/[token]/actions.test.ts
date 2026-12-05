import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { claimAccount } from "./actions";

/**
 * The action is called with no request context, so `headers()` throws and the caller cannot be
 * seen. It must answer at once and reach neither the keys nor the register: an account is not
 * created for a request this server cannot read.
 *
 * The order the refusals prove is the point — the two password boxes are this screen's own
 * question, and the counter stands in front of a scrypt — so the order itself is pinned below
 * against the module's text, where a reordering would otherwise pass every behavioural test.
 */

const SOURCE = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

function form(fields: Readonly<Record<string, string>>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) {
    data.set(name, value);
  }
  return data;
}

describe("the claim action", () => {
  it("refuses two passwords that differ, without a request or a register", async () => {
    const started = Date.now();
    const state = await claimAccount(
      { status: "idle" },
      form({
        token: "a".repeat(43),
        password: "correct horse battery",
        confirmPassword: "correct horse batteyr",
        totpCode: "123456",
        envelope: "payload.signature",
      }),
    );
    expect(state).toEqual({ status: "refused", code: "password_mismatch" });
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it("refuses, rather than throwing, when the request's own context cannot be read", async () => {
    const state = await claimAccount(
      { status: "idle" },
      form({
        token: "a".repeat(43),
        password: "correct horse battery",
        confirmPassword: "correct horse battery",
        totpCode: "123456",
        envelope: "payload.signature",
      }),
    );
    expect(state).toEqual({ status: "refused", code: "unavailable" });
  });

  it("answers the same way for a form with nothing in it, and never throws", async () => {
    // Both boxes absent compare equal, so this reaches the counter and stops there. A thrown
    // action would be an error page; a refusal is a sentence the page can show.
    await expect(claimAccount({ status: "idle" }, new FormData())).resolves.toEqual({
      status: "refused",
      code: "unavailable",
    });
  });

  it("returns a frozen state, so a page cannot edit the code it was given", async () => {
    const state = await claimAccount({ status: "idle" }, new FormData());
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("treats a caller it cannot see as refused, not as one more unbounded caller", () => {
    // Structural, because it cannot be told apart by its answer: this deployment has no register
    // either, so both readings end in the same sentence. What differs is whether a request the
    // server cannot see reaches a scrypt, and only the source says that.
    expect(SOURCE).toMatch(/caller === undefined \|\| !claimLimiter\.take\(caller\)/u);
  });

  it("checks the two boxes, then the counter, and only then the register", () => {
    const mismatch = SOURCE.indexOf('form.get("confirmPassword")');
    const counter = SOURCE.indexOf("claimLimiter.take(");
    const register = SOURCE.indexOf("claimInvite(");
    const keys = SOURCE.indexOf("getOperatorAuth()");
    expect(mismatch).toBeGreaterThan(-1);
    expect(counter).toBeGreaterThan(mismatch);
    expect(keys).toBeGreaterThan(counter);
    expect(register).toBeGreaterThan(keys);
  });

  it("writes no line of its own: the password, the code and the key would all be in it", () => {
    expect(SOURCE).not.toMatch(/console\.|process\.stderr|process\.stdout/u);
  });
});
