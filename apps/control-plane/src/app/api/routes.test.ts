import { describe, expect, it } from "vitest";

import {
  DELETE as evidenceDelete,
  GET as evidence,
  POST as evidencePost,
  PUT as evidencePut,
} from "./evidence/route";
import { GET as metrics } from "./metrics/route";
import { DELETE, GET, PATCH, POST, PUT } from "./mcp/route";

/**
 * What the two route handlers answer when there is no live server, and what they refuse before
 * they would even look for one. The success path needs a database and a built worker and lives in
 * `./mcp/mcp-live.integration.test.ts`.
 *
 * The composition cannot come up in this process: `MCPSHIELD_PEP_WORKER_PATH` is not in the
 * environment of a test run, and without it there is no policy decision point and so no server.
 * That makes every assertion below deterministic rather than dependent on what else is set.
 */

const ORIGIN = "http://127.0.0.1:3000";

/** A request as Next hands it over: the `Host` of the loopback server it is served by. */
function requestOf(headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}/api/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", host: "127.0.0.1:3000", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
}

describe("the MCP route", () => {
  it("answers 503 when there is no live server, with no body at all", async () => {
    const response = await POST(requestOf());
    expect(response.status).toBe(503);
    expect(await response.text()).toBe("");
  });

  it("refuses a cross-origin caller, and a request with no Host, before anything else", async () => {
    // The SDK's own guards: a browser page on another origin must not be able to drive this, and
    // a request that names no host cannot be checked against the loopback allow-list at all.
    for (const headers of [
      { origin: "https://evil.example" },
      { host: "" },
      { host: "evil.example" },
    ]) {
      const response = await POST(requestOf(headers));
      expect(response.status, JSON.stringify(headers)).toBe(403);
    }
    // The port is not part of the check, so the loopback server's own host passes it.
    expect((await POST(requestOf({ host: "127.0.0.1:3000" }))).status).toBe(503);
    expect((await POST(requestOf({ host: "localhost:3000" }))).status).toBe(503);
  });

  it("serves no method but POST", () => {
    for (const [name, handler] of [
      ["GET", GET],
      ["DELETE", DELETE],
      ["PUT", PUT],
      ["PATCH", PATCH],
    ] as const) {
      const response = handler();
      expect(response.status, name).toBe(405);
      expect(response.headers.get("allow"), name).toBe("POST");
    }
  });

  it("never says which variable is missing", async () => {
    const response = await POST(requestOf());
    const serialised = `${await response.text()}${JSON.stringify([...response.headers])}`;
    for (const literal of [
      "DATABASE_URL",
      "MCPSHIELD",
      "postgres",
      "worker",
      "identity",
      "evidence",
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("the metrics route", () => {
  it("answers 503 with a comment, not a zero", async () => {
    const response = await metrics();
    // A zero would read as "nothing happened" when in fact nothing is running.
    expect(response.status).toBe(503);
    expect(await response.text()).toBe("# evorra metrics unavailable\n");
    expect(response.headers.get("content-type")).toBe("text/plain; version=0.0.4; charset=utf-8");
  });

  it("names no variable and no counter it cannot serve", async () => {
    const body = await (await metrics()).text();
    for (const literal of [
      "requests_admitted_total",
      "DATABASE_URL",
      "MCPSHIELD",
      "credit-dossier-read",
    ]) {
      expect(body, literal).not.toContain(literal);
    }
  });
});

describe("the evidence route", () => {
  it("answers 503 with no body when there is nothing to describe", async () => {
    // Synchronous since phase 6: it serves the document this process holds and never produces
    // one, because producing a passport runs the attack corpus and this route has no
    // authentication of its own.
    const response = evidence();
    expect(response.status).toBe(503);
    expect(await response.text()).toBe("");
    expect(response.headers.get("retry-after")).toBeNull();
  });

  it("serves no method but GET", () => {
    for (const [name, handler] of [
      ["POST", evidencePost],
      ["PUT", evidencePut],
      ["DELETE", evidenceDelete],
    ] as const) {
      const response = handler();
      expect(response.status, name).toBe(405);
      expect(response.headers.get("allow"), name).toBe("GET");
    }
  });

  it("names neither the variable at fault nor the policy", async () => {
    const response = evidence();
    const serialised = `${await response.text()}${JSON.stringify([...response.headers])}`;
    for (const literal of ["DATABASE_URL", "MCPSHIELD", "postgres", "credit-dossier-read"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});
