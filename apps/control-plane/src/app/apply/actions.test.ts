import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it, vi } from "vitest";

import { INITIAL_APPLY_STATE } from "@/lib/apply-view";

/**
 * The public action. Without a database configured every call ends at `unavailable`, so the only
 * thing that can change the answer before that is the network counter — which is exactly what
 * these tests watch: the counter runs before the configuration, the form and the register.
 */

const caller = vi.hoisted((): { forwarded: string | undefined } => ({ forwarded: "203.0.113.9" }));

vi.mock("next/headers", () => ({
  headers: () => {
    if (caller.forwarded === undefined) {
      return Promise.reject(new Error("no request context"));
    }
    return Promise.resolve(new Headers({ "x-forwarded-for": caller.forwarded }));
  },
}));

const backend = vi.hoisted(() => ({ intakeCalls: 0 }));

vi.mock("@/lib/backend", () => ({
  intakeDatabase: () => {
    backend.intakeCalls += 1;
    throw new Error("the register must not be reached in this test");
  },
}));

const { submitApplicationAction } = await import("./actions");

function form(): FormData {
  const data = new FormData();
  data.set("applicantSub", "founder@acme-bank.kz");
  data.set("orgLegalName", "Acme Bank JSC");
  data.set("orgCountryChoice", "KZ");
  data.set("orgIdentifierType", "kz_bin");
  data.set("orgIdentifierValue", "971240001315");
  data.set("requestedWorkspaceSlug", "acme-bank");
  return data;
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("submitApplicationAction", () => {
  it("refuses a request whose context cannot be read, and never reaches the register", async () => {
    caller.forwarded = undefined;
    const state = await submitApplicationAction(INITIAL_APPLY_STATE, form());
    expect(state.status).toBe("unavailable");
    expect(Object.isFrozen(state)).toBe(true);
    expect(backend.intakeCalls).toBe(0);
  });

  it("answers unavailable when no database is configured, and gives the values back", async () => {
    caller.forwarded = "198.51.100.1";
    vi.stubEnv("DATABASE_URL", "");
    const state = await submitApplicationAction(INITIAL_APPLY_STATE, form());
    expect(state.status).toBe("unavailable");
    expect(state.values.orgLegalName).toBe("Acme Bank JSC");
    expect(backend.intakeCalls).toBe(0);
  });

  it("counts the network before anything else: the sixth call in a minute is slowed down", async () => {
    caller.forwarded = "192.0.2.77";
    vi.stubEnv("DATABASE_URL", "");
    const answers: string[] = [];
    for (let attempt = 0; attempt < 6; attempt += 1) {
      answers.push((await submitApplicationAction(INITIAL_APPLY_STATE, form())).status);
    }
    expect(answers).toEqual([
      "unavailable",
      "unavailable",
      "unavailable",
      "unavailable",
      "unavailable",
      "rate_limited",
    ]);
    expect(backend.intakeCalls).toBe(0);
  });
});

describe("submitApplicationAction, by its source", () => {
  const source = readFileSync(fileURLToPath(new URL("./actions.ts", import.meta.url)), "utf8");
  const body = source.slice(source.indexOf("export async function submitApplicationAction"));

  it("counts, then reads the configuration, then parses, then counts the address, then writes", () => {
    const order = [
      "callerOf()",
      "networkLimiter.take(",
      "readDatabaseConfig(",
      "parseApplication(",
      "addressLimiter.take(",
      "submitApplication(",
      "await screen(",
      "statusLinkOf(",
    ].map((step) => body.indexOf(step));
    expect(order.every((index) => index >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("writes through the intake handle and no other", () => {
    expect(body).toContain("db: intakeDatabase(database.value)");
    expect(source).not.toMatch(/sharedDatabase/);
  });

  it("screens only the application the writer just minted, on the admission handle", () => {
    expect(body).toContain("await screen(database.value, outcome.applicationId);");
    expect(body.indexOf("await screen(")).toBeGreaterThan(body.indexOf("if (outcome.ok)"));
    const screen = source.slice(source.indexOf("async function screen("));
    expect(screen).toMatch(
      /runAdmissionPipeline\(\s*\{ db: admissionDatabase\(databaseUrl\), platformId: platform\.value \},\s*applicationId,\s*\)/u,
    );
    // The admission handle is reached from the pipeline call and nowhere else; no form field
    // ever names the application to screen.
    expect(source.match(/admissionDatabase\(/gu)).toHaveLength(1);
    expect(source).not.toMatch(/form\.get\("applicationId"\)|formData\.get\("applicationId"\)/u);
  });

  it("signs the status link with the operator session key, after the write and only on success", () => {
    expect(source).toContain("mintApplicationStatusToken({ applicationId, signer: auth.signer })");
    expect(source).not.toMatch(/EVIDENCE|evidence-keys/);
    expect(body.indexOf("statusLinkOf(")).toBeGreaterThan(body.indexOf("if (outcome.ok)"));
  });

  it("logs nothing", () => {
    expect(source).not.toMatch(/console\.|process\.stderr/);
  });
});
