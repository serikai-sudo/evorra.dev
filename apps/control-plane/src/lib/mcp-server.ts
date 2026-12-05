import {
  createCheckpointWriter,
  createPostgresAuditSink,
  type CheckpointWriter,
} from "@mcpshield/audit";
import { parseEnv, type EnvSource } from "@mcpshield/config/env";
import { policyVersions, slugSchema, workspaces, type Database } from "@mcpshield/db";
import { desc, eq, isNotNull } from "drizzle-orm";
import {
  createEd25519Signer,
  createEd25519Verifier,
  sealToolManifest,
  verifyPolicyVersion,
  type Signer,
  type Verifier,
} from "@mcpshield/evidence";
import {
  createIdentityPrincipalResolver,
  createIdentityVerifier,
  verifyToken,
  type IdentityClock,
} from "@mcpshield/identity";
import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import {
  buildToolManifest,
  canonicalDigest,
  canonicalJson,
  cedarLowering,
  contentId,
  liftToIR,
  validateIR,
  type SecurityPolicyIR,
  type SignedToolManifest,
  type ToolBinding,
} from "@mcpshield/security-ir";
import { createEnforcementPdp, type EnforcementPdp } from "@mcpshield/pep";
import type { ValidationBundle } from "@mcpshield/policy-engine";
import {
  createPolicyEnforcedMcpServer,
  type PolicyEnforcedServerConfig,
  type UpstreamToolExecutor,
  type UpstreamToolResult,
  type ToolVocabulary,
} from "@mcpshield/server-factory";
import { createMcpHandler, type McpHttpHandler } from "@modelcontextprotocol/server";
import { z } from "zod";

import { readDatabaseConfig } from "@/env";

import { envelopeOf } from "./policy-register";
import { sharedDatabase } from "./backend";
import { compilerContext, demoModel, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY, type Vocabulary } from "./fixtures";
import { createIdentityPrincipalResolverAdapter, type RequestProvenance } from "./identity-adapter";
import { createInMemoryMetricsSink, type InMemoryMetrics } from "./metrics-sink";
import { workspaceState, currentWorkspace } from "./workspace-context";

/**
 * The first live policy-enforced MCP server in this product. Until now the composition existed
 * only inside the tests of the factory, the security gate and shadow: identity was written and
 * wired to nothing, the metrics sink had no reader, and no process ever started the checkpoint
 * writer. This module is where those four become a running server.
 *
 * It is built here, in the consumer, and not in any package: `server-factory -> identity` would
 * close a turbo cycle through identity's dev edge back to the factory. The consumer that already
 * depends on both is the only place the two can meet.
 *
 * Fail closed throughout. A missing or malformed variable does not degrade to the demo data the
 * rest of this app shows — it means there is no server, and every request to it is answered 503.
 * Nothing here is lazy about security and everything is lazy about cost: the worker PDP, the Cedar
 * bundle and the Postgres pool are built on the first request that needs them, never at build time.
 */

/**
 * The worker bundle's path is configured, not resolved. Webpack rewrites `import.meta.url`, and
 * Next's file tracing does not copy `packages/pep/dist/worker.mjs` or the externals it loads, so
 * the default resolution inside `@mcpshield/pep` cannot be trusted from a Next build. An absolute
 * path also makes the deployment say out loud which worker build it is enforcing with.
 */
const WORKER_PATH_VARIABLE = "MCPSHIELD_PEP_WORKER_PATH";

export function workspaceAudience(base: string, workspaceId: string): string {
  return `${base}/workspaces/${workspaceId}`;
}

export async function machineWorkspace(request: Request): Promise<string | undefined> {
  const db = readDatabaseConfig(process.env);
  const config = liveEnvSchema.safeParse(process.env);
  const signer = createIdentityVerifier(process.env);
  if (db.kind !== "present" || !config.success || !signer.ok) return undefined;
  const token = readBearerToken({ http: { req: request } });
  const result = verifyToken(token, signer.verifier, Date.now());
  if (!result.ok || !config.data.MCPSHIELD_IDENTITY_TRUSTED_ISSUERS.includes(result.claims.iss))
    return undefined;
  const prefix = workspaceAudience(config.data.MCPSHIELD_IDENTITY_AUDIENCE, "");
  if (!result.claims.aud.startsWith(prefix)) return undefined;
  const id = slugSchema.safeParse(result.claims.aud.slice(prefix.length));
  if (!id.success) return undefined;
  const [row] = await sharedDatabase(db.value, id.data)
    .select({ status: workspaces.status })
    .from(workspaces)
    .where(eq(workspaces.id, id.data))
    .limit(1);
  return row?.status === "active" ? id.data : undefined;
}

const liveEnvSchema = z.object({
  MCPSHIELD_IDENTITY_AUDIENCE: z
    .string()
    .min(1)
    .max(256)
    .refine((value) => value !== "*"),
  MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: z
    .string()
    .min(1)
    .max(4_096)
    .transform((raw) => raw.split(",").map((part) => part.trim()))
    .refine((list) => list.length >= 1 && list.every((part) => part.length >= 1)),
  [WORKER_PATH_VARIABLE]: z.string().min(1).startsWith("/"),
});

/** Why there is no live server. Fixed codes: a variable's value never reaches a log or a page. */
export type LiveServerUnavailable =
  | "database_absent"
  | "database_invalid"
  | "identity_invalid"
  | "evidence_invalid"
  | "config_invalid"
  | "policy_lift_failed"
  | "policy_lowering_failed"
  | "policy_compile_failed"
  | "policy_unapproved"
  | "policy_mismatch"
  | "manifest_build_failed"
  | "manifest_seal_failed"
  | "manifest_digest_mismatch"
  | "server_config_refused"
  | "worker_unavailable"
  /** Something on the way up threw instead of answering. There is no half-built server. */
  | "composition_failed";

/** Which mechanisms this process actually stood up. Read by `./live-coverage`, nothing else. */
export type LiveMechanisms = {
  /** The identity resolver is the server's `principalResolver`. */
  readonly identity: boolean;
  /** A signed tool manifest was bound to this bundle, vocabulary and upstream bindings. */
  readonly manifest: boolean;
  /** The audit sink writes to the chain and the checkpoint writer is running. */
  readonly audit: boolean;
  /** Admission bounds and the metrics reader are in place. */
  readonly resilience: boolean;
};

/**
 * What a v2 Evidence Passport is built from. It is taken from the composition rather than derived
 * again, because a passport that described a second lift of the same rule would prove nothing
 * about the server that is running: the manifest binds this bundle's digest, so the bundle in the
 * passport has to be the object the factory enforces.
 *
 * The signer is a handle, not key material — `createEd25519Signer` keeps the bytes in a closure,
 * so this object can be serialised without leaking them.
 */
export type LiveEvidenceParts = {
  readonly requirement: string;
  readonly ir: SecurityPolicyIR;
  readonly bundle: ValidationBundle;
  readonly manifest: SignedToolManifest;
  readonly signer: Signer;
  readonly verifier: Verifier;
  readonly db: Database;
};

export type LiveMcpServer = {
  /**
   * The web-standard face of the MCP endpoint. One handler per process; it constructs a
   * policy-enforced server per request from the shared parts below, which is the lifetime the SDK
   * is built for — a stateless transport refuses to serve a second request, and a stateful one
   * holds a single session, so a process-wide `McpServer` cannot serve HTTP.
   */
  readonly handler: McpHttpHandler;
  readonly pdp: EnforcementPdp;
  readonly metrics: InMemoryMetrics;
  readonly checkpoints: CheckpointWriter;
  readonly mechanisms: LiveMechanisms;
  readonly evidence: LiveEvidenceParts;
  readonly irId: string;
  /**
   * When this composition finished being built, on the `Date.now()` scale.
   *
   * Taken once, here, because nothing else records it: the PDP counts respawns and the metrics are
   * cumulative, so without this field a screen could say how the server is but not how long it has
   * been that way. It is the instant the composition became serveable, not the instant the process
   * started.
   */
  readonly startedAt: number;
  /** Stops the checkpoint timer and the worker PDP. The pool is the process's, not ours. */
  readonly close: () => Promise<void>;
};

export type LiveServerResult =
  | { readonly ok: true; readonly live: LiveMcpServer }
  | { readonly ok: false; readonly code: LiveServerUnavailable };

export type LiveServerOverrides = {
  readonly policy?: BuiltPolicy & { readonly requirement: string };
  readonly source?: EnvSource;
  /** Identity derives `requestContext.hour` from this; injected so a test does not drift. */
  readonly identityNow?: IdentityClock;
  readonly checkpointPolicy?: { readonly minEventsBetween: number; readonly minIntervalMs: number };
};

// --- The policy this server enforces ------------------------------------------------------------

/**
 * The sample rule, lifted to IR and lowered to Cedar. The compiler is run as well and its output
 * compared with the lowering: the manifest binds `canonicalDigest` of the bundle, so the bundle the
 * server enforces and the bundle the manifest names have to be the same object, not two equal ones.
 * A mismatch is a broken invariant, not a degraded mode — there is no server.
 */
type BuiltPolicy = {
  readonly ir: SecurityPolicyIR;
  readonly bundle: ValidationBundle;
};

async function buildPolicy(
  vocabulary: Vocabulary,
): Promise<
  | { readonly ok: true; readonly policy: BuiltPolicy }
  | { readonly ok: false; readonly code: LiveServerUnavailable }
> {
  const context = compilerContext(vocabulary);
  const lifted = liftToIR(SAMPLE_PROPOSAL, context);
  if (!lifted.ok) {
    return { ok: false, code: "policy_lift_failed" };
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    return { ok: false, code: "policy_lowering_failed" };
  }
  // The real compiler on the real requirement, so the policy this server enforces is the one the
  // product compiles and not a hand-written bundle.
  const compiled = await createPolicyCompiler(demoModel).compile(SAMPLE_REQUIREMENT, context);
  if (compiled.status !== "compiled") {
    return { ok: false, code: "policy_compile_failed" };
  }
  // The manifest binds `canonicalDigest` of the bundle, so the bundle enforced and the bundle
  // named have to be one object. Equal-but-separate is not good enough, and a difference here is
  // a broken invariant rather than a degraded mode.
  if (
    canonicalJson({ policies: compiled.policies, schema: compiled.schema }) !==
    canonicalJson(lowered.output)
  ) {
    return { ok: false, code: "policy_mismatch" };
  }
  // Frozen because the handler closes over it for the life of the process and constructs a
  // server per request from it: the bundle the manifest names must stay the bundle enforced.
  return { ok: true, policy: { ir: lifted.ir, bundle: Object.freeze(lowered.output) } };
}

// --- The upstream behind the tools --------------------------------------------------------------

/** What each tool answers. Written here, once, and never derived from the caller's arguments. */
const UPSTREAM_ANSWERS: Readonly<Record<string, string>> = Object.freeze({
  "credit-dossier-read":
    "Dossier: status current, limit 4 500 000 KZT, last review 2026-09-14, no overdue items.",
  "payments-list": "Payments: 3 settled today, 0 pending, 0 returned.",
  "ledger-query": "Ledger: balance reconciled, last close 2026-10-31.",
  "fx-rates": "Rates: USD/KZT 512.40, EUR/KZT 554.10, as of 2026-11-28 09:00.",
  "journal-close": "Journal: period 2026-11 open, close requires a second approver.",
});

const UPSTREAM_IMPL_VERSION = "1.0.0";

/** One implementation id per tool, as the operator declares them to the manifest. */
const UPSTREAM_BINDINGS: Readonly<Record<string, { implId: string; version: string }>> =
  Object.freeze(
    Object.fromEntries(
      Object.keys(UPSTREAM_ANSWERS).map((tool) => [
        tool,
        { implId: `demo-${tool}`, version: UPSTREAM_IMPL_VERSION },
      ]),
    ),
  );

/**
 * A deterministic upstream. It is reached only after an explicit allow that was already audited —
 * the factory calls it from one place, after the decision and the record — so a tool whose policy
 * denies it never runs, however the request was shaped.
 */
const upstream: UpstreamToolExecutor = {
  execute: ({ toolName }): Promise<UpstreamToolResult> => {
    const answer: unknown = Object.getOwnPropertyDescriptor(UPSTREAM_ANSWERS, toolName)?.value;
    return Promise.resolve(
      typeof answer === "string"
        ? { kind: "ok", content: [{ type: "text", text: answer }] }
        : { kind: "error", message: "no implementation" },
    );
  },
};

function vocabularyOf(vocabulary: Vocabulary): ToolVocabulary {
  return Object.fromEntries(
    vocabulary.actions.map((action) => [
      action.id,
      {
        arguments: action.arguments,
        server: action.server,
        sensitivity: action.sensitivity,
        description: action.label,
      },
    ]),
  );
}

function bindingsOf(vocabulary: Vocabulary): { readonly bindings: readonly ToolBinding[] } {
  const bindings = vocabulary.actions.map((action) => {
    const binding = Object.getOwnPropertyDescriptor(UPSTREAM_BINDINGS, action.id)?.value as
      { implId: string; version: string } | undefined;
    return {
      tool: action.id,
      implId: binding?.implId ?? `demo-${action.id}`,
      version: binding?.version ?? UPSTREAM_IMPL_VERSION,
    };
  });
  return { bindings };
}

// --- Composition --------------------------------------------------------------------------------

/**
 * Builds the whole composition, or says why it cannot. Every dependency is checked before the
 * worker starts, so a misconfigured deployment costs no worker and no Postgres connection.
 */
export async function createLiveMcpServer(
  overrides: LiveServerOverrides = {},
): Promise<LiveServerResult> {
  // Never rejects. Several of the constructors below throw on a configuration they refuse —
  // `createIdentityPrincipalResolver` throws `IdentityError("invalid_config")`, the audit sink
  // throws on an unusable database — and a rejected promise here would be remembered by the
  // process singleton and answered as a 500 on every later request instead of a fail-closed 503.
  try {
    return await compose(overrides);
  } catch {
    return { ok: false, code: "composition_failed" };
  }
}

async function compose(overrides: LiveServerOverrides): Promise<LiveServerResult> {
  const source = overrides.source ?? process.env;

  const database = readDatabaseConfig(source);
  if (database.kind === "absent") {
    return { ok: false, code: "database_absent" };
  }
  if (database.kind === "invalid") {
    return { ok: false, code: "database_invalid" };
  }

  let config: z.output<typeof liveEnvSchema>;
  try {
    config = parseEnv(liveEnvSchema, source);
  } catch {
    return { ok: false, code: "config_invalid" };
  }

  const identityVerifier = createIdentityVerifier(source);
  if (!identityVerifier.ok) {
    return { ok: false, code: "identity_invalid" };
  }
  const evidenceSigner = createEd25519Signer(source);
  const evidenceVerifier = createEd25519Verifier(source);
  if (!evidenceSigner.ok || !evidenceVerifier.ok) {
    return { ok: false, code: "evidence_invalid" };
  }

  const built = overrides.policy
    ? { ok: true as const, policy: overrides.policy }
    : await buildPolicy(VOCABULARY);
  if (!built.ok) {
    return { ok: false, code: built.code };
  }
  const policy = built.policy;
  const irId = contentId("ir", policy.ir);

  const manifestSpec = buildToolManifest(policy.ir, bindingsOf(VOCABULARY));
  if (!manifestSpec.ok) {
    return { ok: false, code: "manifest_build_failed" };
  }
  // The manifest is sealed at start-up, by this process, with the operator's key: the signature
  // the factory then verifies is over the bundle digest it is about to enforce.
  const sealed = sealToolManifest(manifestSpec.spec, {
    signer: evidenceSigner.signer,
    clock: { now: () => new Date() },
  });
  if (!sealed.ok) {
    return { ok: false, code: "manifest_seal_failed" };
  }
  const manifest: SignedToolManifest = sealed.manifest;
  if (manifestSpec.spec.cedarBundleDigest !== canonicalDigest(policy.bundle)) {
    return { ok: false, code: "manifest_digest_mismatch" };
  }

  const identity = createIdentityPrincipalResolver({
    verifier: identityVerifier.verifier,
    expectedAudience: workspaceAudience(config.MCPSHIELD_IDENTITY_AUDIENCE, currentWorkspace()),
    trustedIssuers: config.MCPSHIELD_IDENTITY_TRUSTED_ISSUERS,
    ...(overrides.identityNow === undefined ? {} : { now: overrides.identityNow }),
  });
  const principalResolver = createIdentityPrincipalResolverAdapter({
    identity,
    extractToken: readBearerToken,
    extractContext: readRequestProvenance,
  });

  const db = sharedDatabase(database.value, currentWorkspace());
  const metrics = createInMemoryMetricsSink();

  // The Cedar PDP lives in its own thread for the life of the process: a trap, a hang or a crash
  // costs one deny and a respawn. Starting it per request would cost seconds per call.
  let pdp: EnforcementPdp;
  try {
    pdp = await createEnforcementPdp({
      bundle: policy.bundle,
      workerPath: config[WORKER_PATH_VARIABLE],
    });
  } catch {
    return { ok: false, code: "worker_unavailable" };
  }

  const serverConfig: PolicyEnforcedServerConfig = {
    bundle: policy.bundle,
    vocabulary: vocabularyOf(VOCABULARY),
    pdp,
    upstream,
    principalResolver,
    audit: createPostgresAuditSink({ db, timeoutMs: 5_000 }),
    metrics: metrics.sink,
    manifest,
    manifestVerifier: evidenceVerifier.verifier,
    irHash: irId,
    upstreamBindings: UPSTREAM_BINDINGS,
    serverName: "evorra-live",
    serverVersion: "0.1.0",
  };

  // One construction now, so a configuration the factory refuses — including a manifest that does
  // not bind to this bundle — stops the deployment instead of denying every call at runtime.
  try {
    createPolicyEnforcedMcpServer(serverConfig);
  } catch {
    await pdp.close();
    return { ok: false, code: "server_config_refused" };
  }

  const handler = createMcpHandler(() => createPolicyEnforcedMcpServer(serverConfig), {
    // One JSON body per exchange. This server emits no mid-call notifications — a decision, a
    // record and a result — so streaming would add a frame format and nothing else.
    responseMode: "json",
  });

  const checkpoints = createCheckpointWriter({
    db,
    signer: evidenceSigner.signer,
    verifier: evidenceVerifier.verifier,
    ...(overrides.checkpointPolicy === undefined ? {} : { policy: overrides.checkpointPolicy }),
  });
  checkpoints.start();

  return {
    ok: true,
    live: Object.freeze({
      handler,
      pdp,
      metrics,
      checkpoints,
      irId,
      startedAt: Date.now(),
      mechanisms: Object.freeze({
        identity: true,
        manifest: true,
        audit: true,
        resilience: true,
      }),
      evidence: Object.freeze({
        requirement: overrides.policy?.requirement ?? SAMPLE_REQUIREMENT,
        ir: policy.ir,
        bundle: policy.bundle,
        manifest,
        signer: evidenceSigner.signer,
        verifier: evidenceVerifier.verifier,
        db,
      }),
      /**
       * Every part is closed even if an earlier one fails. A `close` that stopped at the first
       * rejection would leave the worker thread and the checkpoint timer behind, and the caller
       * would have no second chance: this object is the only handle to them.
       */
      close: async (): Promise<void> => {
        const outcomes = await Promise.allSettled([
          checkpoints.close(),
          handler.close(),
          pdp.close(),
        ]);
        const failed = outcomes.find((outcome) => outcome.status === "rejected");
        if (failed !== undefined) {
          throw new Error("live_server_close_failed");
        }
      },
    }),
  };
}

// --- Transport readers --------------------------------------------------------------------------

const BEARER = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/;
const DATA_CLASSES = ["public", "internal", "pii", "banking_secrecy"] as const;
const BRANCH = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

export const PROVENANCE_HEADERS = Object.freeze({
  branch: "x-mcpshield-branch",
  dataClass: "x-mcpshield-data-class",
} as const);

/** The HTTP request this MCP message arrived on, when the transport carried one. */
function httpRequestOf(transportContext: unknown): Request | undefined {
  if (typeof transportContext !== "object" || transportContext === null) {
    return undefined;
  }
  const http: unknown = Object.getOwnPropertyDescriptor(transportContext, "http")?.value;
  if (typeof http !== "object" || http === null) {
    return undefined;
  }
  const request: unknown = Object.getOwnPropertyDescriptor(http, "req")?.value;
  return request instanceof Request ? request : undefined;
}

/** Exactly `Bearer <token>`: one space, one token, nothing else. */
export function readBearerToken(transportContext: unknown): string | undefined {
  const header = httpRequestOf(transportContext)?.headers.get("authorization");
  const matched = header === null || header === undefined ? null : BEARER.exec(header);
  return matched?.[1];
}

/**
 * The target branch and the data class of this request, from headers a reverse proxy sets — not
 * from anything the agent's own JSON-RPC payload carries. `hour` is deliberately absent: identity
 * derives it from its own clock, so an agent cannot move the policy's working-hours window.
 */
export function readRequestProvenance(transportContext: unknown): RequestProvenance | undefined {
  const headers = httpRequestOf(transportContext)?.headers;
  if (headers === undefined) {
    return undefined;
  }
  const branch = headers.get(PROVENANCE_HEADERS.branch);
  const dataClass = headers.get(PROVENANCE_HEADERS.dataClass);
  if (branch === null || !BRANCH.test(branch)) {
    return undefined;
  }
  const known = DATA_CLASSES.find((candidate) => candidate === dataClass);
  return known === undefined ? undefined : { branch, dataClass: known };
}

// --- Process singleton --------------------------------------------------------------------------

type LiveServerStore = {
  version: bigint;
  instance: Promise<LiveServerResult> | undefined;
  settled: LiveMcpServer | undefined;
  settledFailure: LiveServerUnavailable | undefined;
};

/**
 * One composition per process, not per module instance. A production Next build compiles this
 * module once per webpack layer it is reached from (the page render, a Server Action, the route
 * handler), and each copy has its own module scope: with a `let` here, an action that asked for the
 * endpoint started a second PDP worker and a second checkpoint writer beside the page's. The store
 * lives on `globalThis` under one key (see `process-state.ts`), so every copy finds the same one.
 */
const getStore = () =>
  workspaceState<LiveServerStore>("live-mcp-server", () => ({
    version: -1n,
    instance: undefined,
    settled: undefined,
    settledFailure: undefined,
  }));

/**
 * The composition for this process, built once. A failure is remembered too: a deployment whose
 * key is malformed must not retry the whole build on every request, and it must not start a second
 * worker while the first one is still starting.
 */
export async function getLiveMcpServer(): Promise<LiveServerResult> {
  const store = getStore();
  const config = readDatabaseConfig(process.env);
  if (config.kind !== "present") {
    store.settledFailure = config.kind === "absent" ? "database_absent" : "database_invalid";
    return { ok: false, code: store.settledFailure };
  }
  try {
    const db = sharedDatabase(config.value, currentWorkspace());
    const [row] = await db
      .select()
      .from(policyVersions)
      .where(isNotNull(policyVersions.approverSub))
      .orderBy(desc(policyVersions.versionNumber))
      .limit(1);
    if (!row) {
      store.settledFailure = "policy_unapproved";
      return { ok: false, code: "policy_unapproved" };
    }
    if (store.instance && store.version >= row.versionNumber) return await store.instance;
    const verifier = createEd25519Verifier(process.env);
    const envelope = envelopeOf(row);
    const ir = validateIR(row.policyIr);
    if (
      !verifier.ok ||
      !envelope ||
      !verifyPolicyVersion(envelope, { verifier: verifier.verifier }).valid ||
      !ir.ok ||
      contentId("ir", ir.ir) !== `ir-${row.irHash}`
    )
      return { ok: false, code: "policy_mismatch" };
    const lowered = cedarLowering.lower(ir.ir);
    if (!lowered.ok || canonicalDigest(lowered.output) !== row.bundleDigest)
      return { ok: false, code: "policy_mismatch" };
    const previous = store.instance;
    store.version = row.versionNumber;
    store.settled = undefined;
    store.settledFailure = undefined;
    store.instance = (async () => {
      const prior = await previous;
      if (prior?.ok) await prior.live.close();
      const result = await createLiveMcpServer({
        policy: { ir: ir.ir, bundle: lowered.output, requirement: row.requirementText },
      });
      if (store.version === row.versionNumber) {
        if (result.ok) store.settled = result.live;
        else store.settledFailure = result.code;
      }
      return result;
    })();
    return await store.instance;
  } catch {
    return { ok: false, code: "composition_failed" };
  }
}

/**
 * The composition, but only if it is already running.
 *
 * A screen that merely wants to know which policy is deployed must not be the thing that starts a
 * worker thread, opens Postgres and seals a manifest. A promise cannot be read synchronously, so
 * the result is recorded when it settles and this answers `undefined` until then. The caller shows
 * what it knows and claims nothing about what it does not.
 */
export function getLiveServerSnapshot(): LiveMcpServer | undefined {
  const store = getStore();
  return store.settled;
}

/**
 * What came of the build, if anything has.
 *
 * `getLiveServerSnapshot()` cannot tell "still building" from "built and failed", and a screen that
 * reads only that one says the endpoint is on its way while it is in fact never coming. The code is
 * from a fixed set and names the step that refused, never the value at fault, so it is safe to
 * render. Free, like the snapshot: both read a module variable that the build sets when it settles.
 */
export type LiveServerOutcome =
  | { readonly kind: "running"; readonly live: LiveMcpServer }
  | { readonly kind: "failed"; readonly code: LiveServerUnavailable }
  /** Nothing has settled: either nobody has asked for the endpoint, or the build is in flight. */
  | { readonly kind: "building" };

export function getLiveServerOutcome(): LiveServerOutcome {
  const { settled, settledFailure } = getStore();
  if (settled !== undefined) {
    return { kind: "running", live: settled };
  }
  return settledFailure === undefined
    ? { kind: "building" }
    : { kind: "failed", code: settledFailure };
}
