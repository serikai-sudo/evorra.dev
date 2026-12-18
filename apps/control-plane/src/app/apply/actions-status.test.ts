import { createIdentityKeyPairFromKeys } from "@mcpshield/identity";
import { generateKeyPairSync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { openApplicationStatusToken } from "@/lib/application-status-token";
import { INITIAL_APPLY_STATE } from "@/lib/apply-view";

/**
 * The status link the submit screen hands over. The writer is replaced by one that succeeds, so
 * these tests watch only what happens after a successful write: a link signed by the operator
 * session key when the deployment has one, and no link, never an invented one, when it does not.
 */

const APP = "app_7Fk3Rb9xQ2m0Td5Lp8Wq1A";

const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
const keys = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
if (!keys.ok) {
  throw new Error(keys.code);
}
const KEYS = keys;

const request = vi.hoisted(
  (): { headers: Record<string, string>; auth: boolean; client: number } => ({
    headers: {},
    auth: true,
    client: 0,
  }),
);

vi.mock("next/headers", () => ({
  headers: () => Promise.resolve(new Headers(request.headers)),
}));

vi.mock("@/lib/backend", () => ({ intakeDatabase: () => ({}) }));

vi.mock("@/lib/application-intake", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/application-intake")>();
  return {
    ...actual,
    submitApplication: () => Promise.resolve({ ok: true, applicationId: APP }),
  };
});

vi.mock("@/lib/operator-auth", () => ({
  getOperatorAuth: () =>
    request.auth
      ? { ok: true, signer: KEYS.signer, verifier: KEYS.verifier }
      : { ok: false, code: "missing_session_key" },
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

beforeEach(() => {
  request.client += 1;
  request.auth = true;
  vi.stubEnv("DATABASE_URL", "postgres://user:placeholder@127.0.0.1:5432/db");
});

afterEach(() => {
  vi.unstubAllEnvs();
});

function headersFor(extra: Record<string, string>): Record<string, string> {
  return { "x-forwarded-for": `198.51.100.${String(request.client)}`, ...extra };
}

describe("submitApplicationAction, the status link", () => {
  it("hands over a link on a trusted origin whose token opens this application", async () => {
    request.headers = headersFor({ host: "evorra.bank.kz", "x-forwarded-proto": "https" });
    const state = await submitApplicationAction(INITIAL_APPLY_STATE, form());
    expect(state.status).toBe("submitted");
    if (state.status !== "submitted") return;
    expect(state.applicationId).toBe(APP);
    const prefix = "https://evorra.bank.kz/apply/status/";
    expect(state.statusLink?.startsWith(prefix)).toBe(true);
    const token = state.statusLink?.slice(prefix.length);
    expect(openApplicationStatusToken({ token, verifier: KEYS.verifier })).toEqual({
      ok: true,
      applicationId: APP,
    });
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("keeps the path alone when the host header is not a trusted origin", async () => {
    request.headers = headersFor({ host: "evorra.bank.kz" });
    const state = await submitApplicationAction(INITIAL_APPLY_STATE, form());
    expect(state.status === "submitted" ? state.statusLink : "").toMatch(
      /^\/apply\/status\/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u,
    );
  });

  it("still reports the submission, with no link, when the deployment has no session key", async () => {
    request.headers = headersFor({ host: "evorra.bank.kz", "x-forwarded-proto": "https" });
    request.auth = false;
    const state = await submitApplicationAction(INITIAL_APPLY_STATE, form());
    expect(state.status).toBe("submitted");
    expect("statusLink" in state).toBe(false);
  });
});
