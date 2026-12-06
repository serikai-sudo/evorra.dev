import { canonicalDigest } from "@mcpshield/security-ir";
import { proposePolicyVersion, approvePolicyVersion } from "@/lib/policy-register";
import { POST } from "./route";
import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { existsSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";

import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  operatorMemberships,
  workspaces,
  readDatabaseEnv,
} from "@mcpshield/db";
import { createIdentityKeyPairFromKeys, signToken, type IdentitySigner } from "@mcpshield/identity";
import { asc, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  createEd25519Verifier,
  sealPolicyVersion,
  parsePassport,
  verifyPassport,
} from "@mcpshield/evidence";

import { attestationsOf } from "@/lib/live-coverage";
import { buildLivePassport, exportLivePassport } from "@/lib/live-passport";
import {
  createLiveMcpServer,
  getLiveServerSnapshot,
  workspaceAudience,
  type LiveMcpServer,
} from "@/lib/mcp-server";
import { renderPrometheus } from "@/lib/metrics-sink";

/**
 * The one place identity, the worker PDP, the Postgres audit chain, the signed tool manifest, the
 * metrics reader and the checkpoint writer meet on a real `tools/call`. Everything below the HTTP
 * handler is the production composition: the same `createLiveMcpServer` a request to `/api/mcp`
 * builds, over a throwaway database migrated with the real migrations.
 *
 * Outside the main gate on purpose (`*.integration.test.ts`): it needs a live Postgres and a built
 * `packages/pep/dist/worker.mjs`, and `pnpm test` must keep running without either.
 *
 *   pnpm --filter @mcpshield/pep build
 *   pnpm --filter @mcpshield/control-plane test:integration
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../../../.env", import.meta.url));
const MIGRATIONS_FOLDER = fileURLToPath(
  new URL("../../../../../../packages/db/migrations", import.meta.url),
);
const WORKER_PATH = fileURLToPath(
  new URL("../../../../../../packages/pep/dist/worker.mjs", import.meta.url),
);

const AUDIENCE = "evorra-control-plane";
const OTHER_AUDIENCE = "evorra-staging";
const ISSUER = "bank-idp";
const AGENT = "credit-bot";
/** 10:00 UTC: inside the sample rule's 9..18 window, and fixed so the suite cannot drift. */
const FIXED_NOW = Date.UTC(2026, 10, 28, 10, 0, 0);
const AFTER_HOURS = Date.UTC(2026, 10, 28, 20, 0, 0);

function serverUrl(): string {
  if (existsSync(ROOT_ENV_FILE)) {
    process.loadEnvFile(ROOT_ENV_FILE);
  }
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

type Pem = { readonly privatePem: string; readonly publicPem: string };

/** One Ed25519 pair, in the two PEM forms the packages read from the environment. */
function pemPair(): Pem {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function keyPair(): { readonly signer: IdentitySigner; readonly pem: Pem } {
  const pem = pemPair();
  const result = createIdentityKeyPairFromKeys({ privateKey: pem.privatePem });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return { signer: result.signer, pem };
}

function tokenOf(signer: IdentitySigner, overrides: Record<string, unknown> = {}): string {
  const result = signToken(
    {
      iss: ISSUER,
      sub: AGENT,
      aud: `${AUDIENCE}/workspaces/test-workspace`,
      iat: FIXED_NOW - 1_000,
      exp: FIXED_NOW + 120_000,
      scopes: [],
      onBehalfOf: { userId: "u-aigerim", roles: ["credit_officer"], branch: "astana-hq" },
      delegationDepth: 0,
      agentLabels: ["credit_officer"],
      jti: "jti-live-1",
      ...overrides,
    },
    signer,
  );
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.token;
}

type Call = {
  readonly token?: string | undefined;
  readonly branch?: string | undefined;
  readonly dataClass?: string | undefined;
};

let database: { readonly url: string; readonly name: string } | undefined;
let live: LiveMcpServer | undefined;
let identitySigner: IdentitySigner | undefined;
let foreignSigner: IdentitySigner | undefined;
let liveSource: Record<string, string> | undefined;
let afterHoursLive: LiveMcpServer | undefined;
let nextId = 0;

/** One JSON-RPC exchange over the handler's web-standard face, as a client would send it. */
async function rpc(
  method: string,
  params: unknown,
  call: Call = {},
  target?: LiveMcpServer,
): Promise<{ readonly status: number; readonly body: unknown }> {
  const server = target ?? live;
  if (server === undefined) {
    throw new Error("no live server");
  }
  nextId += 1;
  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  });
  if (call.token !== undefined) {
    headers.set("authorization", `Bearer ${call.token}`);
  }
  if (call.branch !== undefined) {
    headers.set("x-mcpshield-branch", call.branch);
  }
  if (call.dataClass !== undefined) {
    headers.set("x-mcpshield-data-class", call.dataClass);
  }
  const response = await server.handler.fetch(
    new Request("http://127.0.0.1:3000/api/mcp", {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: nextId, method, params }),
    }),
  );
  const text = await response.text();
  return { status: response.status, body: parseBody(text) };
}

/**
 * A Streamable HTTP answer is either one JSON body or an SSE stream whose `data:` frames carry the
 * JSON-RPC messages. A client announces it accepts both, so this helper reads both.
 */
function parseBody(text: string): unknown {
  if (text === "") {
    return undefined;
  }
  if (!text.startsWith("event:") && !text.startsWith("data:")) {
    return JSON.parse(text) as unknown;
  }
  const frames = text
    .split("\n")
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice("data:".length).trim())
    .filter((payload) => payload !== "");
  const last = frames.at(-1);
  return last === undefined ? undefined : (JSON.parse(last) as unknown);
}

/** The tool result of a `tools/call`, whatever the envelope around it. */
function toolResult(body: unknown): { isError: boolean; text: string } {
  const result = (body as { result?: { isError?: boolean; content?: { text?: string }[] } }).result;
  return {
    isError: result?.isError === true,
    text: result?.content?.[0]?.text ?? "",
  };
}

async function callTool(
  name: string,
  args: Record<string, unknown>,
  call: Call,
): Promise<{ isError: boolean; text: string }> {
  const answer = await rpc("tools/call", { name, arguments: args }, call);
  return toolResult(answer.body);
}

const LEGIT: Call = { branch: "astana-hq", dataClass: "pii" };

beforeAll(async () => {
  const name = `cp_live_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  database = { url: url.toString(), name };
  const handle = createDatabase(database.url);
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS_FOLDER,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await handle.db.execute(
    sql`insert into workspaces (id, name) values ('test-workspace', 'Test workspace')`,
  );
  await handle.close();

  const identity = keyPair();
  identitySigner = identity.signer;
  foreignSigner = keyPair().signer;
  const evidence = pemPair();
  liveSource = {
    DATABASE_URL: database.url,
    MCPSHIELD_IDENTITY_PUBLIC_KEY: identity.pem.publicPem,
    MCPSHIELD_IDENTITY_AUDIENCE: AUDIENCE,
    MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: ISSUER,
    MCPSHIELD_EVIDENCE_PRIVATE_KEY: evidence.privatePem,
    MCPSHIELD_EVIDENCE_PUBLIC_KEY: evidence.publicPem,
    MCPSHIELD_PEP_WORKER_PATH: WORKER_PATH,
  };

  const result = await createLiveMcpServer({
    source: liveSource,
    identityNow: () => FIXED_NOW,
    // The production defaults wait for 1000 events and a minute; the writer's behaviour under
    // them is the audit package's own tests. Here it only has to anchor this run.
    checkpointPolicy: { minEventsBetween: 1, minIntervalMs: 1_000 },
  });
  if (!result.ok) {
    throw new Error(`live server unavailable: ${result.code}`);
  }
  live = result.live;
}, 120_000);

afterAll(async () => {
  await afterHoursLive?.close();
  await live?.close();
  if (database !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
  }
}, 60_000);

describe("the live MCP endpoint", () => {
  it("lists the tools a legitimate agent may see", async () => {
    const token = tokenOf(identitySigner as IdentitySigner);
    const answer = await rpc("tools/list", {}, { ...LEGIT, token });
    const names = (
      (answer.body as { result?: { tools?: { name?: string }[] } }).result?.tools ?? []
    ).map((tool) => tool.name);
    expect(answer.status).toBe(200);
    // Visibility is derived from the permit's labels; the sample rule names one tool.
    expect(names).toEqual(["credit-dossier-read"]);
  });

  it("allows the call the policy permits, and reaches the upstream", async () => {
    const token = tokenOf(identitySigner as IdentitySigner);
    const result = await callTool(
      "credit-dossier-read",
      { clientId: "c-001" },
      { ...LEGIT, token },
    );
    expect(result.isError).toBe(false);
    expect(result.text).toContain("Dossier:");
  });

  it("refuses a call with no token, and one signed by another key, the same way", async () => {
    const results = [
      await callTool("credit-dossier-read", { clientId: "c-001" }, LEGIT),
      await callTool(
        "credit-dossier-read",
        { clientId: "c-001" },
        { ...LEGIT, token: tokenOf(foreignSigner as IdentitySigner) },
      ),
      await callTool(
        "credit-dossier-read",
        { clientId: "c-001" },
        { ...LEGIT, token: tokenOf(identitySigner as IdentitySigner, { aud: OTHER_AUDIENCE }) },
      ),
    ];
    for (const [index, result] of results.entries()) {
      expect(result.isError, String(index)).toBe(true);
      // One fixed text: the client cannot tell a missing token from a forged one.
      expect(result.text, String(index)).toBe("Access check failed");
    }
  });

  it("denies a tool the policy does not permit, byte for byte like an unknown one", async () => {
    const token = tokenOf(identitySigner as IdentitySigner);
    const forbidden = await callTool("journal-close", { journalId: "j-001" }, { ...LEGIT, token });
    const unknown = await callTool("no-such-tool", {}, { ...LEGIT, token });
    expect(forbidden.text).toBe("Access denied by security policy");
    expect(unknown).toEqual(forbidden);
  });

  it("takes the branch, the data class and the hour from trusted state, not the agent", async () => {
    const token = tokenOf(identitySigner as IdentitySigner);
    const args = { clientId: "c-001" };

    // Another branch than the user's: the permit's own-branch condition fails.
    const otherBranch = await callTool("credit-dossier-read", args, {
      ...LEGIT,
      branch: "almaty-satbayev",
      token,
    });
    expect(otherBranch.text).toBe("Access denied by security policy");

    // Banking secrecy: the forbid covers every tool.
    const secrecy = await callTool("credit-dossier-read", args, {
      ...LEGIT,
      dataClass: "banking_secrecy",
      token,
    });
    expect(secrecy.text).toBe("Access denied by security policy");

    // The hour is identity's own, and no header can move it. The proof is a second composition
    // identical but for its clock: the same token, the same headers, the same arguments, and the
    // call is outside the working-hours window.
    const second = await createLiveMcpServer({
      source: liveSource as Record<string, string>,
      identityNow: () => AFTER_HOURS,
    });
    if (!second.ok) {
      throw new Error(second.code);
    }
    afterHoursLive = second.live;
    const lateToken = tokenOf(identitySigner as IdentitySigner, {
      iat: AFTER_HOURS - 1_000,
      exp: AFTER_HOURS + 120_000,
    });
    const late = await rpc(
      "tools/call",
      { name: "credit-dossier-read", arguments: args },
      { ...LEGIT, token: lateToken },
      second.live,
    );
    expect(toolResult(late.body).text).toBe("Access denied by security policy");
  });

  it("wrote the decisions to the chain, in order, naming the agent from the token", async () => {
    const handle = createDatabase((database as { url: string }).url);
    try {
      const rows = await handle.db
        .select({
          sequenceNumber: auditEvents.sequenceNumber,
          eventType: auditEvents.eventType,
          toolName: auditEvents.toolName,
          payload: auditEvents.payload,
        })
        .from(auditEvents)
        .orderBy(asc(auditEvents.sequenceNumber));

      const allowed = rows.filter(
        (row) =>
          row.eventType === "authorize" &&
          (row.payload as { decision?: string }).decision === "allow",
      );
      expect(allowed.length).toBeGreaterThanOrEqual(1);
      const first = allowed[0];
      expect((first?.payload as { agentId?: string }).agentId).toBe(AGENT);
      expect((first?.payload as { onBehalfOf?: string }).onBehalfOf).toBe("u-aigerim");
      // The allow is followed by the upstream's own record: the decision precedes the execution.
      const after = rows.filter(
        (row) => Number(row.sequenceNumber) > Number(first?.sequenceNumber ?? 0n),
      );
      expect(after[0]?.eventType).toBe("upstream_ok");

      // A refusal before the policy is still recorded, and carries no principal.
      const checkFailures = rows.filter(
        (row) =>
          row.eventType === "upstream_error" &&
          (row.payload as { code?: string }).code === "principal_resolve_failed",
      );
      expect(checkFailures.length).toBeGreaterThanOrEqual(3);
      // Nothing of the transport travels into the trail: not the header it arrived on, and not
      // the branch or the data class the resolver derived.
      const payloads = JSON.stringify(rows.map((row) => row.payload));
      for (const literal of ["Bearer", "authorization", "astana-hq", "pii", "x-mcpshield"]) {
        expect(payloads, literal).not.toContain(literal);
      }
    } finally {
      await handle.close();
    }
  });

  it("counts the traffic it served, and anchors the chain with a checkpoint", async () => {
    const rendered = renderPrometheus((live as LiveMcpServer).metrics.snapshot());
    expect(rendered).toMatch(/requests_admitted_total\{method="tools\/call"\} \d+/);
    expect(rendered).toContain('requests_admitted_total{method="tools/list"} 1');
    expect(rendered).toContain('upstream_outcome_total{result="ok"} 1');
    expect(rendered).toContain('upstream_outcome_total{result="principal_resolve_failed"} 3');
    // Everything that was admitted has settled.
    expect(rendered).toContain('inflight_current{method="tools/call"} 0');

    const tick = await (live as LiveMcpServer).checkpoints.tick();
    // Either this tick wrote one or an earlier timer tick already did; both mean the chain is
    // anchored by a signature, which is what domain 22 is about.
    const stored = createDatabase((database as { url: string }).url);
    try {
      const rows = await stored.db.execute(sql`select count(*)::int as n from audit_checkpoints`);
      const count = (rows.rows[0] as { n?: number } | undefined)?.n ?? 0;
      expect(tick.written || count > 0).toBe(true);
      expect(count).toBeGreaterThanOrEqual(1);
    } finally {
      await stored.close();
    }
  });

  it("reports exactly the mechanisms this process stood up", () => {
    const attestations = attestationsOf(live);
    expect(attestations).toEqual({
      identityIntegrity: { bound: true, verified: true },
      toolManifest: { bound: true, verified: true },
      auditIntegrity: { bound: true, verified: true },
      resourceResilience: { bound: true, verified: true },
    });
    // Domain 20 is not among them: the operator contour exists as primitives and is not wired.
    expect(Object.hasOwn(attestations, "controlPlaneIntegrity")).toBe(false);
    expect(attestationsOf(undefined)).toEqual({});
  });
});

describe("the live Evidence Passport", () => {
  it("builds from the running composition and verifies against its own IR", async () => {
    if (live === undefined || liveSource === undefined) {
      throw new Error("no live server");
    }
    const built = await buildLivePassport({ live });
    if (!built.ok) {
      throw new Error(built.code);
    }
    const passport = built.passport;
    const verifier = createEd25519Verifier(liveSource);
    if (!verifier.ok) {
      throw new Error(verifier.code);
    }
    // Nothing is taken on trust: the four layers, the cross-layer report and the coverage are all
    // re-derived from the IR in the file, and the nested signatures are checked one by one.
    expect(verifyPassport(passport, { verifier: verifier.verifier })).toEqual({
      valid: true,
      failures: [],
    });

    // The manifest in the file is the one the factory bound at start-up, over this very bundle.
    expect(passport.toolManifest?.spec.irId).toBe(live.irId);
    expect(passport.toolManifest).toEqual(live.evidence.manifest);
    // The checkpoint writer has ticked by now, so the chain's anchor travels with the policy.
    expect(passport.checkpoint?.checkpoint.sequenceNumber).toBeGreaterThanOrEqual(1);
    expect(passport.attestations.auditIntegrity).toEqual({ bound: true, verified: true });

    // Honest to the end: what is enforced says what backs it, and nothing outside the four built
    // layers is called proven.
    const status = (id: string) => passport.coverage.domains.find((d) => d.domainId === id);
    expect(["01", "02", "03", "04"].map((id) => status(id)?.status)).toEqual([
      "proven",
      "proven",
      "proven",
      "proven",
    ]);
    expect(status("05")?.backedBy).toEqual(["signed_identity"]);
    expect(status("06")?.backedBy).toEqual(["signed_manifest"]);
    expect(status("22")?.backedBy).toEqual(["signed_checkpoints"]);
    expect(status("20")?.status).toBe("not_enforced");
    expect(passport.coverage.domains.filter((d) => d.status === "proven")).toHaveLength(4);
  }, 180_000);

  it("is a file the regulator can take away and check offline", async () => {
    if (live === undefined || liveSource === undefined) {
      throw new Error("no live server");
    }
    // The download serves what was built, never a build of its own: the route behind it has no
    // authentication, so it must not be a way to spend seconds of CPU on the attack corpus.
    const rebuilt = await buildLivePassport({ live });
    if (!rebuilt.ok) {
      throw new Error(rebuilt.code);
    }
    const exported = exportLivePassport();
    if (!exported.ok) {
      throw new Error(exported.code);
    }
    const parsed = parsePassport(exported.body);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    const verifier = createEd25519Verifier(liveSource);
    if (!verifier.ok) {
      throw new Error(verifier.code);
    }
    expect(verifyPassport(parsed.value, { verifier: verifier.verifier })).toEqual({
      valid: true,
      failures: [],
    });
    // And the deployment's own public key is the only one that will do.
    const foreign = createEd25519Verifier({
      MCPSHIELD_EVIDENCE_PUBLIC_KEY: pemPair().publicPem,
    });
    if (!foreign.ok) {
      throw new Error(foreign.code);
    }
    expect(verifyPassport(parsed.value, { verifier: foreign.verifier }).valid).toBe(false);
  }, 180_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));

it("routes a signed machine request to the issuing workspace's approved policy", async () => {
  if (!database || !live || !liveSource || !identitySigner) throw new Error("fixture unavailable");
  const handle = createDatabase(database.url);
  const db = handle.forWorkspace("test-workspace");
  const signer = identitySigner;
  const evidence = live.evidence;
  const author = "author@workspace.example";
  const approver = "approver@workspace.example";
  const request = (workspace: string) => {
    const now = Date.now();
    const token = tokenOf(signer, {
      aud: workspaceAudience(AUDIENCE, workspace),
      iat: now,
      exp: now + 60_000,
    });
    return new Request("http://127.0.0.1:3000/api/mcp", {
      method: "POST",
      headers: {
        host: "127.0.0.1:3000",
        authorization: `Bearer ${token}`,
        accept: "application/json, text/event-stream",
        "content-type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
  };
  try {
    for (const [name, value] of Object.entries(liveSource)) vi.stubEnv(name, value);
    await handle.db.insert(workspaces).values({ id: "other-workspace", name: "Other workspace" });
    for (const sub of [author, approver]) {
      await handle.db.insert(operatorAccounts).values({
        sub,
        email: sub,
        passwordHash: "oauth:google",
        provider: "google",
        mfaRequired: false,
        roles: ["reviewer"],
      });
      await handle.db
        .insert(operatorMemberships)
        .values({ workspaceId: "test-workspace", sub, roles: ["operator"] });
    }
    const proposed = await proposePolicyVersion(db, {
      authorSub: author,
      requirementText: evidence.requirement,
      irHash: live.irId.slice(3),
      policyIr: evidence.ir,
      bundleDigest: canonicalDigest(evidence.bundle),
    });
    expect(proposed).toEqual({ ok: true, versionNumber: 1 });
    expect((await POST(request("test-workspace"))).status).toBe(503);
    const approval = await approvePolicyVersion(db, {
      versionNumber: 1,
      approverSub: approver,
      seal: (input) => sealPolicyVersion(input, { signer: evidence.signer }),
    });
    expect(approval.ok).toBe(true);
    const served = await POST(request("test-workspace"));
    expect(served.status).toBe(200);
    expect(parseBody(await served.text())).toHaveProperty("result.tools");
    expect(getLiveServerSnapshot()?.evidence.ir).toEqual(evidence.ir);
    expect((await POST(request("other-workspace"))).status).toBe(503);
    expect((await POST(request("missing-workspace"))).status).toBe(403);
  } finally {
    await getLiveServerSnapshot()?.close();
    vi.unstubAllEnvs();
    await handle.close();
  }
});
