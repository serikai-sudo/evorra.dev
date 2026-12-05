import { describe, expect, it } from "vitest";

import { compileRequirement, proposePolicy } from "./actions";

/**
 * The two Server Actions of this screen, called the way an HTTP client calls them: with no
 * request context at all.
 *
 * This is the shape of the attack the actions have to survive. A Server Action is a POST endpoint
 * and this build of Next has no middleware in front of one, so the layout's redirect and the
 * page's `notFound()` do not stand between a caller and the action: its id is in the client bundle
 * of a screen any signed in operator can load. Outside a request `cookies()` throws, which is the
 * weakest possible session, and both actions have to refuse on it without doing any work.
 *
 * The decisions themselves are `propose.test.ts`; this file is about the door.
 */

describe("the compile action", () => {
  it("refuses a caller it cannot identify, and runs no compile or attack corpus", async () => {
    const started = Date.now();
    const state = await compileRequirement(
      { status: "idle" },
      formWith("Credit officers may read the dossier of clients in their own branch."),
    );
    // `unavailable` is what this screen already shows for a builder it cannot use, so the answer
    // tells an unauthorised caller nothing. What it must not be is `checked`, `rejected` or
    // `needs_clarification`: each of those is the compiler's output.
    expect(state).toEqual({ status: "unavailable" });
    // A real run is a compile plus twenty attacks, around a minute. Refusing is immediate, which
    // is the point: the process-wide single-flight slot is never taken.
    expect(Date.now() - started).toBeLessThan(5_000);
  }, 30_000);
});

describe("the propose action", () => {
  it("refuses the same caller, and writes nothing", async () => {
    expect(await proposePolicy({ status: "idle" }, formWith("Anything at all."))).toEqual({
      status: "forbidden",
    });
  }, 30_000);
});

function formWith(requirement: string): FormData {
  const form = new FormData();
  form.set("requirement", requirement);
  return form;
}
