import type { PepState, PepStatus } from "@mcpshield/pep";
import type { StatusTone } from "@mcpshield/ui/components/status-pill";

import type { LiveMcpServer, LiveServerOutcome } from "./mcp-server";
import { METRIC_LABEL_VALUES, type MetricsSnapshot } from "./metrics-sink";

/**
 * The running composition, shaped into what one screen shows.
 *
 * Pure on purpose, and it takes the composition as an argument rather than reaching for the
 * singleton, the way `live-coverage.ts` does: every claim this file makes can then be tested
 * against a composition a test built, without a worker thread or a database.
 *
 * Nothing here computes a rate, a trend or a latency. The counters are cumulative and carry no
 * timestamps, and no agent event carries a duration, so a number of that kind would be invented.
 */

/** The one server this deployment serves; a registry arrives with deploy. */
export const SERVER_NAME = "Credit dossier";

// --- The endpoint's own state -------------------------------------------------------------------

/**
 * Two states beyond the worker's five, and they are not the same thing.
 *
 * `building` means nothing has settled: either nobody has asked for the endpoint yet, or the build
 * is in flight. `unavailable` means the build ran and refused, which is permanent for this process
 * because the result is memoised. Collapsing them would have the screen promise an endpoint that
 * is never coming, on every refresh, forever.
 */
export type EndpointState = PepState | "building" | "unavailable";

export type EndpointStatus = {
  readonly state: EndpointState;
  readonly tone: StatusTone;
  readonly label: string;
  /** One line under the pill, or nothing when there is nothing true to add. */
  readonly detail?: string;
  /** How long it has been serving. Absent unless the worker is ready: see `endpointStatus`. */
  readonly runningFor?: string;
  /** True only while the endpoint is actually answering calls. */
  readonly serving: boolean;
};

const STATE_TONE: Readonly<Record<EndpointState, StatusTone>> = {
  ready: "ok",
  restarting: "warn",
  half_open: "warn",
  broken: "err",
  closed: "neutral",
  building: "neutral",
  unavailable: "err",
};

const STATE_LABEL: Readonly<Record<EndpointState, string>> = {
  ready: "serving",
  restarting: "restarting",
  half_open: "recovering",
  broken: "not serving",
  closed: "closed",
  building: "starting",
  unavailable: "cannot start",
};

/**
 * Which step of the build refused, in words. The codes are a closed set and name the step, never
 * the value at fault, so every one of them is safe to put on a screen.
 */
const FAILURE_STEP: Readonly<Record<LiveServerUnavailableCode, string>> = {
  database_absent: "no database is configured for the audit chain",
  database_invalid: "the configured database address is not usable",
  config_invalid: "the endpoint's own configuration is incomplete",
  identity_invalid: "the agent identity key is missing or malformed",
  evidence_invalid: "the evidence signing key is missing or malformed",
  policy_lift_failed: "the rule could not be lifted into a policy",
  policy_lowering_failed: "the policy could not be lowered to Cedar",
  policy_compile_failed: "the compiler did not produce a policy for this rule",
  policy_unapproved: "this workspace needs an approved policy",
  policy_mismatch: "the compiled policy and the lowered one are not the same",
  manifest_build_failed: "a tool manifest could not be built for this policy",
  manifest_seal_failed: "the tool manifest could not be signed",
  manifest_digest_mismatch: "the manifest does not match this compiled bundle",
  worker_unavailable: "the policy worker did not come up",
  server_config_refused: "the enforcing server refused this configuration",
  composition_failed: "the endpoint could not be composed",
};

type LiveServerUnavailableCode = Extract<LiveServerOutcome, { kind: "failed" }>["code"];

/**
 * Why the endpoint is in the state it is in, in the words the PDP actually reports.
 *
 * `lastFailure` is a fixed code from a closed set, so it is printed as it stands. A state with
 * nothing recorded against it gets no line, because inventing a cause is the one thing a status
 * line must not do.
 */
const FAILURE_LABEL: Readonly<Record<NonNullable<PepStatus["lastFailure"]>, string>> = {
  deadline: "a decision did not come back in time",
  worker_exit: "the policy worker exited",
  worker_error: "the policy worker errored",
  resource_limit: "the policy worker hit its memory limit",
  poisoned: "the policy engine was left unusable",
  invalid_reply: "the policy worker broke its protocol",
  startup_failed: "the policy worker never came up",
};

/** Whole minutes, then hours. A second-by-second figure on a 2 s refresh is noise. */
export function runningFor(startedAt: number, now: number): string | undefined {
  if (!Number.isFinite(startedAt) || !Number.isFinite(now) || now < startedAt) {
    return undefined;
  }
  const minutes = Math.floor((now - startedAt) / 60_000);
  if (minutes < 1) {
    return "less than a minute";
  }
  if (minutes < 60) {
    return `${String(minutes)} min`;
  }
  const hours = Math.floor(minutes / 60);
  return `${String(hours)} h ${String(minutes % 60)} min`;
}

/**
 * `now` is a parameter with a default so a test can fix it and a component never reads a clock:
 * `react-hooks/purity` refuses `Date.now()` in a component body, and it is right to, even for a
 * Server Component that re-renders every two seconds.
 */
export function endpointStatus(
  outcome: LiveServerOutcome,
  now: number = Date.now(),
): EndpointStatus {
  if (outcome.kind === "building") {
    return Object.freeze({
      state: "building",
      tone: STATE_TONE.building,
      label: STATE_LABEL.building,
      detail: "the endpoint is being composed; nothing has been served from this process yet",
      serving: false,
    });
  }
  if (outcome.kind === "failed") {
    // Permanent for this process: the build memoises its result, so a refresh will not change it.
    return Object.freeze({
      state: "unavailable",
      tone: STATE_TONE.unavailable,
      label: STATE_LABEL.unavailable,
      detail: `${FAILURE_STEP[outcome.code]}. A refresh will not change this: the result is kept for the life of the process.`,
      serving: false,
    });
  }
  const live = outcome.live;
  const status = live.pdp.status();
  // Only a server that is serving reports an uptime. A worker that went down hours ago would
  // otherwise read "serving for 3 h" beside a pill that says it is not serving at all.
  const running = status.state === "ready" ? runningFor(live.startedAt, now) : undefined;
  const builtFor = status.state === "ready" ? undefined : runningFor(live.startedAt, now);
  const failure = status.lastFailure;
  const probe = status.nextProbeAt;
  const parts: string[] = [];
  if (failure !== undefined && status.state !== "ready") {
    parts.push(FAILURE_LABEL[failure]);
  }
  if (probe !== undefined && probe > now) {
    parts.push(`next attempt in ${String(Math.ceil((probe - now) / 1000))} s`);
  }
  if (status.respawns > 0) {
    parts.push(
      `${String(status.respawns)} ${status.respawns === 1 ? "restart" : "restarts"} so far`,
    );
  }
  if (builtFor !== undefined) {
    parts.push(`composed ${builtFor} ago`);
  }
  return Object.freeze({
    state: status.state,
    tone: STATE_TONE[status.state],
    label: STATE_LABEL[status.state],
    ...(parts.length === 0 ? {} : { detail: parts.join(" · ") }),
    ...(running === undefined ? {} : { runningFor: running }),
    serving: status.state === "ready",
  });
}

// --- What the endpoint may execute --------------------------------------------------------------

/** One tool, exactly as the signed manifest records it. Nothing is added and nothing reworded. */
export type ToolRow = {
  readonly tool: string;
  /** `implId@version`: the executor the manifest names for this tool. */
  readonly implementation: string;
  readonly arguments: readonly string[];
  readonly endpoints: readonly string[];
  readonly effects: readonly string[];
};

export type ManifestView = {
  readonly tools: readonly ToolRow[];
  /** 32 hex of the key that sealed the manifest, and when it was sealed. */
  readonly keyId?: string;
  readonly sealedAt: string;
  readonly irId: string;
  readonly bundleDigest: string;
};

export function manifestView(live: LiveMcpServer): ManifestView {
  const { spec, producedAt, signature } = live.evidence.manifest;
  return Object.freeze({
    // The manifest's order, not a sorted one: this is the document that was signed.
    tools: spec.tools.map((entry) =>
      Object.freeze({
        tool: entry.tool,
        implementation: `${entry.implId}@${entry.version}`,
        arguments: entry.arguments.map(
          (argument) => `${argument.name}: ${argument.type}${argument.required ? "" : "?"}`,
        ),
        endpoints: entry.endpoints.map(
          (endpoint) =>
            `${endpoint.host}:${String(endpoint.port)}/${endpoint.protocol} · ${endpoint.zone}`,
        ),
        effects: entry.effects.map(
          (effect) =>
            `${effect.operation} ${effect.dataset}${
              effect.columns.length === 0 ? "" : ` (${effect.columns.join(", ")})`
            }`,
        ),
      }),
    ),
    ...(signature === undefined ? {} : { keyId: signature.keyId }),
    sealedAt: producedAt,
    irId: spec.irId,
    bundleDigest: spec.cedarBundleDigest,
  });
}

// --- What protects it ---------------------------------------------------------------------------

export type MechanismRow = {
  /** Two digits, as the domain registry names it. */
  readonly domain: string;
  readonly label: string;
  readonly detail: string;
  /**
   * `configured` is the honest word, not `standing`. These four flags are set once when the
   * composition is built, so they say what this endpoint was built with; they do not say that it
   * is enforcing anything right now. A worker that is `broken` refuses every call, and the
   * mechanisms are still configured. The screen reads the state for the other half.
   */
  readonly configured: "yes" | "no" | "unknown";
};

/**
 * The four mechanisms of the composition, with the domain each one closes.
 *
 * They stand together or there is no server: `compose()` sets all four when it succeeds and
 * returns a code when it does not, so these are not four independent facts and the screen says so.
 * `controlPlaneIntegrity` (domain 20) is absent here for the same reason it is absent from
 * `live-coverage.ts`: the operator contour exists as primitives and the server does not use it.
 */
export function mechanismRows(outcome: LiveServerOutcome): readonly MechanismRow[] {
  const mechanisms = outcome.kind === "running" ? outcome.live.mechanisms : undefined;
  /**
   * While the build is in flight nothing is known, and "no" would be a claim. Once it has failed,
   * the endpoint does not exist and nothing is configured, which is a fact.
   */
  const unknown = outcome.kind === "building";
  /**
   * An own data property with the literal `true`, the same rule `live-coverage.ts` applies to this
   * very object. A getter or an inherited flag stands for nothing: the composition sets these
   * itself, so anything that merely reads as truthy did not come from it.
   */
  const stands = (key: keyof LiveMcpServer["mechanisms"]): "yes" | "no" | "unknown" => {
    if (unknown) {
      return "unknown";
    }
    return mechanisms !== undefined &&
      Object.getOwnPropertyDescriptor(mechanisms, key)?.value === true
      ? "yes"
      : "no";
  };
  return Object.freeze([
    {
      domain: "05",
      label: "Identity before the decision",
      detail: "every call carries an Ed25519 token this deployment's key verifies",
      configured: stands("identity"),
    },
    {
      domain: "06",
      label: "A signed manifest of executors",
      detail: "the endpoint refuses to start unless the manifest matches this policy and bundle",
      configured: stands("manifest"),
    },
    {
      domain: "22",
      label: "An append-only audit chain",
      detail: "every decision is hashed into the chain and anchored by signed checkpoints",
      configured: stands("audit"),
    },
    {
      domain: "15",
      label: "Bounds on what it accepts",
      detail: "admission limits and a per-principal quota, with the counters to see them work",
      configured: stands("resilience"),
    },
  ]);
}

// --- Counters -----------------------------------------------------------------------------------

export type CounterRow = {
  readonly label: string;
  readonly value: number;
};

export type CounterView = {
  /** Admitted by method, cumulative for the life of this process. */
  readonly admitted: readonly CounterRow[];
  /** Turned away at admission, by reason. These leave no audit record, by design. */
  readonly rejected: readonly CounterRow[];
  /** Admitted and not yet settled. The one figure here that is of this instant. */
  readonly inFlight: readonly CounterRow[];
  /** How `tools/call` ended: `ok`, or one of the nine fixed failure codes. */
  readonly outcomes: readonly CounterRow[];
};

/**
 * The counters, read from a snapshot.
 *
 * Only declared label values are shown, and a declared value with no samples shows as zero: the
 * difference between "none happened" and "this build does not count that" is worth keeping, and
 * the snapshot keeps it by rendering an empty family rather than omitting it.
 *
 * What is deliberately not here: a policy deny. `denyBeforePdp` and `deny` in the factory touch no
 * recorder, so a deny is in the audit chain and in no counter. A tile reading "blocked" from
 * `upstream_outcome_total` would be counting upstream failures and calling them refusals.
 */
export function counterView(snapshot: MetricsSnapshot): CounterView {
  const total = (name: string, label: string, value: string): number => {
    const family = snapshot.find((candidate) => candidate.name === name);
    if (family === undefined) {
      return 0;
    }
    let sum = 0;
    for (const sample of family.samples) {
      if (sample.labels[label] === value && Number.isFinite(sample.value)) {
        sum += sample.value;
      }
    }
    return sum;
  };
  const rows = (name: string, label: string, values: readonly string[]): readonly CounterRow[] =>
    Object.freeze(
      values.map((value) => Object.freeze({ label: value, value: total(name, label, value) })),
    );

  return Object.freeze({
    admitted: rows("requests_admitted_total", "method", METRIC_LABEL_VALUES.methods),
    rejected: rows("requests_rejected_total", "reason", METRIC_LABEL_VALUES.reasons),
    inFlight: rows("inflight_current", "method", METRIC_LABEL_VALUES.methods),
    outcomes: rows("upstream_outcome_total", "result", METRIC_LABEL_VALUES.outcomes),
  });
}

/** The sum of a counter's rows, for the one number a tile shows. */
export function counterTotal(rows: readonly CounterRow[]): number {
  return rows.reduce((sum, row) => sum + row.value, 0);
}
