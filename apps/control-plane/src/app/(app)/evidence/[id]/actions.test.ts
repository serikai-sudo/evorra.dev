import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { describe, expect, it } from "vitest";

import { getLivePassportSnapshot, resetLivePassport } from "@/lib/live-passport";

import { buildPassport } from "./actions";

/**
 * The build action, called the way an HTTP client calls it: with no request context at all.
 *
 * That is the shape of the attack it has to survive. A Server Action is a POST endpoint and this
 * build of Next has no middleware in front of one, so the layout's redirect does not stand between
 * a caller and this action: its id is in the client bundle of a screen any signed-in operator can
 * load. Outside a request `cookies()` throws, which is the weakest possible session, and the
 * action has to refuse on it without spending seconds of CPU on an attack corpus.
 */

describe("the build action", () => {
  it("refuses a caller it cannot identify, and runs no attack corpus", async () => {
    resetLivePassport();
    const started = Date.now();
    expect(await buildPassport()).toEqual({ status: "forbidden" });
    // A real build compiles the policy and runs twenty attacks: seconds. Refusing is immediate,
    // and nothing was produced.
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(getLivePassportSnapshot()).toEqual({ kind: "none" });
  }, 30_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));
