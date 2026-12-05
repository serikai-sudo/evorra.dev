import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  createLiveMcpServer,
  PROVENANCE_HEADERS,
  readBearerToken,
  readRequestProvenance,
} from "./mcp-server";

/**
 * The live composition's refusals, which is everything about it that can be tested without a
 * database and a built worker. The success path needs both and lives in
 * `src/app/api/mcp/mcp-live.integration.test.ts`, outside the gate.
 *
 * What these tests are for: a missing or malformed variable must produce a *code*, never a
 * rejection and never a half-built server. Several constructors in the composition throw on a
 * configuration they refuse, and a rejected promise would be remembered by the process singleton
 * and answered as a 500 on every later request.
 */

function publicPem(): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

function privatePem(): string {
  const { privateKey } = generateKeyPairSync("ed25519");
  return privateKey.export({ type: "pkcs8", format: "pem" }).toString();
}

/** Everything the composition needs, with no database: enough to reach each later check. */
function sourceOf(overrides: Record<string, string | undefined> = {}): Record<string, string> {
  const base: Record<string, string | undefined> = {
    DATABASE_URL: "postgres://user:pw@127.0.0.1:5432/nowhere",
    MCPSHIELD_IDENTITY_PUBLIC_KEY: publicPem(),
    MCPSHIELD_IDENTITY_AUDIENCE: "evorra-control-plane",
    MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: "bank-idp",
    MCPSHIELD_EVIDENCE_PRIVATE_KEY: privatePem(),
    MCPSHIELD_EVIDENCE_PUBLIC_KEY: publicPem(),
    MCPSHIELD_PEP_WORKER_PATH: "/nonexistent/worker.mjs",
    ...overrides,
  };
  return Object.fromEntries(
    Object.entries(base).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
}

describe("the live composition, when it cannot be built", () => {
  it.each([
    ["no database", { DATABASE_URL: undefined }, "database_absent"],
    ["a malformed database url", { DATABASE_URL: "not-a-url" }, "database_invalid"],
    ["no identity audience", { MCPSHIELD_IDENTITY_AUDIENCE: undefined }, "config_invalid"],
    ["a wildcard audience", { MCPSHIELD_IDENTITY_AUDIENCE: "*" }, "config_invalid"],
    ["no trusted issuer", { MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: undefined }, "config_invalid"],
    ["a relative worker path", { MCPSHIELD_PEP_WORKER_PATH: "dist/worker.mjs" }, "config_invalid"],
    ["no worker path", { MCPSHIELD_PEP_WORKER_PATH: undefined }, "config_invalid"],
    ["no identity key", { MCPSHIELD_IDENTITY_PUBLIC_KEY: undefined }, "identity_invalid"],
    ["a malformed identity key", { MCPSHIELD_IDENTITY_PUBLIC_KEY: "nonsense" }, "identity_invalid"],
    [
      "a private key where the public one goes",
      { MCPSHIELD_IDENTITY_PUBLIC_KEY: privatePem() },
      "identity_invalid",
    ],
    ["no evidence key", { MCPSHIELD_EVIDENCE_PRIVATE_KEY: undefined }, "evidence_invalid"],
    ["a malformed evidence key", { MCPSHIELD_EVIDENCE_PUBLIC_KEY: "nonsense" }, "evidence_invalid"],
  ])("answers with a code and not a rejection: %s", async (_label, overrides, code) => {
    await expect(createLiveMcpServer({ source: sourceOf(overrides) })).resolves.toEqual({
      ok: false,
      code,
    });
  });

  it("stops at the worker rather than serving without a policy decision point", async () => {
    // Every variable is well formed and the worker bundle is not there: the last thing to fail is
    // the PDP, and a composition without one is no composition.
    const result = await createLiveMcpServer({ source: sourceOf() });
    expect(result).toEqual({ ok: false, code: "worker_unavailable" });
  }, 60_000);

  it("never names the value at fault, only the variable's role", async () => {
    const secret = "postgres://admin:S3cretPassw0rd@db.internal:5432/bank";
    const results = await Promise.all([
      createLiveMcpServer({ source: sourceOf({ DATABASE_URL: `${secret}?sslmode=bad mode` }) }),
      createLiveMcpServer({
        source: sourceOf({ MCPSHIELD_IDENTITY_PUBLIC_KEY: "key-material-abcdef" }),
      }),
      createLiveMcpServer({
        source: sourceOf({ MCPSHIELD_IDENTITY_AUDIENCE: "audience‮evil" }),
      }),
    ]);
    const serialized = JSON.stringify(results);
    for (const literal of ["S3cretPassw0rd", "db.internal", "key-material-abcdef", "evil"]) {
      expect(serialized, literal).not.toContain(literal);
    }
    expect(results.every((result) => !result.ok)).toBe(true);
  });
});

describe("the transport readers", () => {
  function contextOf(headers: Record<string, string>): unknown {
    return { http: { req: new Request("http://127.0.0.1:3000/api/mcp", { headers }) } };
  }

  it("reads exactly one bearer token", () => {
    // A header value cannot carry a bidi mark at all: `Headers` refuses to encode one, so that
    // class of smuggling is closed by the platform before this reader is reached.
    expect(() => contextOf({ authorization: "Bearer abc‮" })).toThrow();
    expect(readBearerToken(contextOf({ authorization: "Bearer abc.def-ghi" }))).toBe("abc.def-ghi");
    for (const header of [
      "bearer abc",
      "Bearer",
      "Bearer ",
      "Bearer  abc",
      "Bearer abc def",
      "Basic abc",
      "Bearer abc,def",
      "Bearer YWJj YWJj",
      "BearerBearer abc",
    ]) {
      expect(readBearerToken(contextOf({ authorization: header })), header).toBeUndefined();
    }
    expect(readBearerToken(contextOf({}))).toBeUndefined();
  });

  it("reads the branch and the data class, and nothing else", () => {
    expect(
      readRequestProvenance(
        contextOf({
          [PROVENANCE_HEADERS.branch]: "astana-hq",
          [PROVENANCE_HEADERS.dataClass]: "pii",
        }),
      ),
    ).toEqual({ branch: "astana-hq", dataClass: "pii" });

    for (const headers of [
      {},
      { [PROVENANCE_HEADERS.branch]: "astana-hq" },
      { [PROVENANCE_HEADERS.dataClass]: "pii" },
      { [PROVENANCE_HEADERS.branch]: "astana-hq", [PROVENANCE_HEADERS.dataClass]: "secret" },
      { [PROVENANCE_HEADERS.branch]: "", [PROVENANCE_HEADERS.dataClass]: "pii" },
      { [PROVENANCE_HEADERS.branch]: "../etc/passwd", [PROVENANCE_HEADERS.dataClass]: "pii" },
      { [PROVENANCE_HEADERS.branch]: "a".repeat(200), [PROVENANCE_HEADERS.dataClass]: "pii" },
    ]) {
      expect(readRequestProvenance(contextOf(headers)), JSON.stringify(headers)).toBeUndefined();
    }
  });

  it("never reads an hour from the transport", () => {
    // The policy's working-hours window is identity's own clock. A header claiming an hour must
    // change nothing, so the readers do not even look for one.
    const withHour = contextOf({
      [PROVENANCE_HEADERS.branch]: "astana-hq",
      [PROVENANCE_HEADERS.dataClass]: "pii",
      "x-mcpshield-hour": "10",
    });
    expect(readRequestProvenance(withHour)).toEqual({ branch: "astana-hq", dataClass: "pii" });
    expect(Object.keys(readRequestProvenance(withHour) ?? {})).toEqual(["branch", "dataClass"]);
  });

  it("ignores a context that carries no HTTP request", () => {
    for (const context of [
      undefined,
      null,
      {},
      { http: null },
      { http: {} },
      { http: { req: "not a request" } },
      { mcpReq: { signal: new AbortController().signal } },
      Object.create({ http: { req: new Request("http://127.0.0.1/") } }),
    ]) {
      expect(readBearerToken(context), JSON.stringify(context ?? null)).toBeUndefined();
      expect(readRequestProvenance(context), JSON.stringify(context ?? null)).toBeUndefined();
    }
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
