import { isAbsolute } from "node:path";
import {
  MessageChannel,
  type MessagePort,
  receiveMessageOnPort,
  Worker,
} from "node:worker_threads";

import {
  type AuthorizationBundle,
  type AuthzDecision,
  type AuthzRequest,
  type Diagnostic,
  type EngineInfo,
  snapshotPlainData,
  type ValidationBundle,
  type ValidationResult,
} from "@mcpshield/policy-engine";

import type { z } from "zod";

import {
  type CallBundle,
  configSchema,
  controlSchema,
  type InboundMessage,
  type ParsedConfig,
  PEP_MESSAGES,
  pepDeny,
  pepDiagnostic,
  pepInvalid,
  type ReplyMessage,
  replySchema,
  SIGNAL,
} from "./protocol";
import {
  type EnforcementPdp,
  type PepConfig,
  PepError,
  type PepFailure,
  type PepState,
  type PepStatus,
} from "./types";

/**
 * The PDP as seen by server-factory: the synchronous policy-engine contract, answered by a
 * Cedar worker thread. A call posts the snapshot of its input to the worker and blocks in
 * Atomics.wait on a shared cell until the worker has posted its reply (or the deadline passes,
 * or the worker's exit hook marks the cell). Every failure of the worker, hang, crash, trap
 * (`poisoned`), protocol violation, costs the current call a deny and the worker its life: the
 * PDP terminates it and spawns a fresh one while answering deny, until the consecutive-failure
 * budget is spent and it stays `broken` (all deny, process alive). The hot path never throws.
 */

type Live = {
  readonly worker: Worker;
  readonly rpc: MessagePort;
  readonly signal: Int32Array;
};

type Started = {
  readonly live: Live;
  readonly info: EngineInfo;
  readonly validation: ValidationResult;
};

type Settings = ParsedConfig & { readonly workerPath: string | URL };

type CallOutcome<T> =
  | { readonly ok: true; readonly value: T; readonly poisoned: boolean }
  | { readonly ok: false; readonly failure: PepFailure | "not_transferable" };

const noop = (): void => undefined;

/** The package's own worker build, `dist/worker.mjs`, next to this file's folder. */
export function defaultWorkerPath(): URL {
  return new URL("../dist/worker.mjs", import.meta.url);
}

// --- Configuration ----------------------------------------------------------------------------

const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** Only schema field names are reported: record keys below `bundle.policies` are caller data. */
function fieldOf(path: readonly PropertyKey[]): string {
  const head = path[0];
  if (typeof head !== "string" || !FIELD_NAME.test(head)) {
    return "config";
  }
  if (head === "bundle") {
    const second = path[1];
    return second === "policies" || second === "schema" ? `bundle.${second}` : "bundle";
  }
  return head;
}

/** An unknown key is reported by name when it looks like an identifier, else as `config`. */
function fieldOfIssue(issue: z.core.$ZodIssue): string {
  if (issue.code === "unrecognized_keys") {
    const key = issue.keys[0];
    return key !== undefined && FIELD_NAME.test(key) ? key : "config";
  }
  return fieldOf(issue.path);
}

/** Only a file on disk may be the worker: an absolute path or a `file:` URL. */
function isWorkerPath(value: unknown): value is string | URL {
  return (
    (typeof value === "string" && isAbsolute(value)) ||
    (value instanceof URL && value.protocol === "file:")
  );
}

/** Reads the operator's config; whatever it throws while being read is `invalid_config: config`. */
function parseConfig(raw: unknown): Settings {
  try {
    return parseConfigUnsafe(raw);
  } catch (error: unknown) {
    throw error instanceof PepError ? error : new PepError("invalid_config", "config");
  }
}

function parseConfigUnsafe(raw: unknown): Settings {
  if (typeof raw !== "object" || raw === null) {
    throw new PepError("invalid_config", "config");
  }
  const shape = raw as Readonly<Record<string, unknown>>;
  const workerPath = Object.hasOwn(shape, "workerPath") ? shape["workerPath"] : undefined;
  if (workerPath !== undefined && !isWorkerPath(workerPath)) {
    throw new PepError("invalid_config", "workerPath");
  }
  const rest: Record<string, unknown> = {};
  for (const key of Object.keys(shape)) {
    if (key !== "workerPath") {
      rest[key] = shape[key];
    }
  }
  const snapshot = snapshotPlainData(rest);
  if (!snapshot.ok) {
    throw new PepError("invalid_config", fieldOf(snapshot.path.split(".")));
  }
  const parsed = configSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new PepError("invalid_config", issue === undefined ? "config" : fieldOfIssue(issue));
  }
  return { ...parsed.data, workerPath: workerPath ?? defaultWorkerPath() };
}

// --- Worker lifecycle -------------------------------------------------------------------------

function freezeValidation(result: ValidationResult): ValidationResult {
  const freezeAll = (diagnostics: readonly Diagnostic[]): readonly Diagnostic[] =>
    Object.freeze(diagnostics.map((diagnostic) => Object.freeze({ ...diagnostic })));
  return Object.freeze({
    valid: result.valid,
    errors: freezeAll(result.errors),
    warnings: freezeAll(result.warnings),
  });
}

/** Terminates a worker and forgets it; a late `error` from it is swallowed, never thrown. */
function dispose(live: Live): Promise<void> {
  live.rpc.close();
  live.worker.removeAllListeners();
  live.worker.on("error", noop);
  return live.worker.terminate().then(noop, noop);
}

type Spawn = {
  readonly promise: Promise<Started>;
  /** Abandons a start that is still pending: the worker is terminated, the promise rejects. */
  readonly cancel: () => void;
};

/** Starts one worker and waits for its `ready` report. Rejects with `worker_unavailable` only. */
function spawn(settings: Settings): Spawn {
  let cancel: () => void = noop;
  const promise = new Promise<Started>((resolveStarted, rejectStarted) => {
    const rpc = new MessageChannel();
    const control = new MessageChannel();
    const signal = new Int32Array(new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT));
    let worker: Worker;
    try {
      worker = new Worker(settings.workerPath, {
        workerData: { rpc: rpc.port2, control: control.port2, signal, bundle: settings.bundle },
        transferList: [rpc.port2, control.port2],
        // The worker sees no environment, arguments or Node flags of the host process.
        env: {},
        argv: [],
        execArgv: [],
        resourceLimits: { maxOldGenerationSizeMb: settings.workerMemoryMb },
      });
    } catch {
      rpc.port1.close();
      control.port1.close();
      rejectStarted(new PepError("worker_unavailable"));
      return;
    }
    // A running PDP never keeps a process alive by itself; `close()` is the explicit shutdown.
    worker.unref();

    let settled = false;
    const finish = (outcome: Started | undefined): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      control.port1.off("message", onControl);
      control.port1.close();
      worker.off("error", onFailure);
      worker.off("exit", onFailure);
      if (outcome === undefined) {
        void dispose({ worker, rpc: rpc.port1, signal });
        rejectStarted(new PepError("worker_unavailable"));
        return;
      }
      resolveStarted(outcome);
    };
    const onFailure = (): void => {
      finish(undefined);
    };
    const onControl = (raw: unknown): void => {
      const snapshot = snapshotPlainData(raw);
      const message = snapshot.ok ? controlSchema.safeParse(snapshot.value) : undefined;
      if (message === undefined || !message.success || message.data.type !== "ready") {
        finish(undefined);
        return;
      }
      finish({
        live: { worker, rpc: rpc.port1, signal },
        info: Object.freeze({ ...message.data.info }),
        validation: freezeValidation(message.data.validation),
      });
    };
    const timer = setTimeout(onFailure, settings.startupTimeoutMs);
    // The started control port keeps the loop alive until `ready`; the timer must not outlive a
    // process that has nothing else to do.
    timer.unref();
    control.port1.on("message", onControl);
    worker.on("error", onFailure);
    worker.on("exit", onFailure);
    cancel = onFailure;
  });
  return { promise, cancel };
}

// --- Reply coherence: the main thread re-checks what policy-engine guarantees ---------------------

/** Policy ids the worker was given for this call: the only ids a reason may name. */
function policyIdsOf(
  bundle: CallBundle,
  initPolicies: Readonly<Record<string, string>>,
): Set<string> {
  if (bundle.kind === "init") {
    return new Set(Object.keys(initPolicies));
  }
  const policies = isRecord(bundle.value) ? bundle.value["policies"] : undefined;
  return new Set(isRecord(policies) ? Object.keys(policies) : []);
}

/**
 * policy-engine never answers allow with errors, without a reason, or with a reason that is not
 * a policy of the bundle (engine.ts). A reply that does is not the engine's and is not believed.
 */
function isCoherentDecision(decision: AuthzDecision, policyIds: ReadonlySet<string>): boolean {
  if (!decision.reasons.every((id) => policyIds.has(id))) {
    return false;
  }
  return (
    decision.decision === "deny" || (decision.errors.length === 0 && decision.reasons.length > 0)
  );
}

function isCoherentValidation(result: ValidationResult): boolean {
  return !result.valid || result.errors.length === 0;
}

function classifyError(error: unknown): PepFailure {
  return error instanceof Error && Reflect.get(error, "code") === "ERR_WORKER_OUT_OF_MEMORY"
    ? "resource_limit"
    : "worker_error";
}

// --- Synchronous round trip --------------------------------------------------------------------

function seqOf(raw: unknown): number | undefined {
  if (typeof raw === "object" && raw !== null && Object.hasOwn(raw, "seq")) {
    const seq: unknown = Reflect.get(raw, "seq");
    return typeof seq === "number" ? seq : undefined;
  }
  return undefined;
}

/** Drains the port: the reply to `seq` if it is there and well-formed, `"invalid"` if malformed. */
function takeReply(port: MessagePort, seq: number): ReplyMessage | "invalid" | undefined {
  for (;;) {
    const received = receiveMessageOnPort(port);
    if (received === undefined) {
      return undefined;
    }
    const raw: unknown = received.message;
    if (seqOf(raw) !== seq) {
      continue;
    }
    const snapshot = snapshotPlainData(raw);
    const reply = snapshot.ok ? replySchema.safeParse(snapshot.value) : undefined;
    return reply?.success === true ? reply.data : "invalid";
  }
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function samePolicies(candidate: unknown, init: Readonly<Record<string, string>>): boolean {
  if (!isRecord(candidate)) {
    return false;
  }
  const initKeys = Object.keys(init);
  return (
    Object.keys(candidate).length === initKeys.length &&
    initKeys.every((key) => Object.hasOwn(candidate, key) && candidate[key] === init[key])
  );
}

function hasExactKeys(value: Readonly<Record<string, unknown>>, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function stateMessage(state: PepState): string {
  switch (state) {
    case "restarting":
      return PEP_MESSAGES.restarting;
    // A recovery attempt is indistinguishable from `broken` to a caller: same fixed text, so no
    // new response shape reaches the client or the attack corpus.
    case "broken":
    case "half_open":
      return PEP_MESSAGES.broken;
    case "closed":
      return PEP_MESSAGES.closed;
    case "ready":
      return PEP_MESSAGES.restarting;
  }
}

function failureMessage(failure: PepFailure): string {
  switch (failure) {
    case "deadline":
      return PEP_MESSAGES.deadline;
    case "invalid_reply":
      return PEP_MESSAGES.invalidReply;
    case "worker_exit":
    case "worker_error":
    case "resource_limit":
    case "poisoned":
    case "startup_failed":
      return PEP_MESSAGES.workerExit;
  }
}

// --- The PDP ---------------------------------------------------------------------------------

type Ctx = {
  state: PepState;
  live: Live | undefined;
  respawns: number;
  consecutiveFailures: number;
  lastFailure: PepFailure | undefined;
  seq: number;
  waiters: (() => void)[];
  /** Cancels the spawn in flight while `restarting` or `half_open`. */
  pending: (() => void) | undefined;
  closing: Promise<void> | undefined;
  /** The cooldown waiting to attempt one respawn out of `broken`. */
  cooldownTimer: ReturnType<typeof setTimeout> | undefined;
  halfOpenAttempts: number;
  nextProbeAt: number | undefined;
};

async function start(settings: Settings): Promise<EnforcementPdp> {
  const first = await spawn(settings).promise;
  if (!first.validation.valid) {
    await dispose(first.live);
    throw new PepError("invalid_config", "bundle");
  }
  const info = first.info;
  const initValidation = first.validation;
  const ctx: Ctx = {
    state: "ready",
    live: first.live,
    respawns: 0,
    consecutiveFailures: 0,
    lastFailure: undefined,
    seq: 0,
    waiters: [],
    pending: undefined,
    closing: undefined,
    cooldownTimer: undefined,
    halfOpenAttempts: 0,
    nextProbeAt: undefined,
  };

  const transition = (state: PepState): void => {
    ctx.state = state;
    if (state !== "restarting" && state !== "half_open") {
      const waiters = ctx.waiters;
      ctx.waiters = [];
      for (const wake of waiters) {
        wake();
      }
    }
  };

  const attach = (live: Live): void => {
    live.worker.on("error", (error: unknown) => {
      if (ctx.live === live) {
        fail(classifyError(error));
      }
    });
    live.worker.on("exit", () => {
      if (ctx.live === live) {
        fail("worker_exit");
      }
    });
  };

  /** Starts a worker for the state in flight (`restarting` or `half_open`) and serves it. */
  const launch = (): void => {
    const spawned = spawn(settings);
    ctx.pending = spawned.cancel;
    spawned.promise.then(
      (started) => {
        ctx.pending = undefined;
        if (ctx.state !== "restarting" && ctx.state !== "half_open") {
          void dispose(started.live);
          return;
        }
        if (!started.validation.valid) {
          void dispose(started.live);
          fail("startup_failed");
          return;
        }
        ctx.live = started.live;
        attach(started.live);
        transition("ready");
      },
      () => {
        ctx.pending = undefined;
        fail("startup_failed");
      },
    );
  };

  /**
   * Half-open recovery: after the cooldown the PDP attempts exactly one respawn, and the respawn
   * is itself the probe — the worker has to load Cedar and validate the init bundle, which is the
   * same check `spawn` already performs at start. No call of a caller is interpreted: a `deny` is
   * a decision, not a symptom, and in a deny-by-default deployment most of them are legitimate.
   * The attempt does not refund the budget, so the next failure returns the PDP to `broken` and
   * only an answer a worker actually serves restores it (`decide`/`check`).
   */
  const scheduleRecovery = (): void => {
    if (ctx.cooldownTimer !== undefined || ctx.closing !== undefined) {
      return;
    }
    const timer = setTimeout(() => {
      ctx.cooldownTimer = undefined;
      ctx.nextProbeAt = undefined;
      if (ctx.state !== "broken") {
        return;
      }
      ctx.halfOpenAttempts += 1;
      ctx.respawns += 1;
      transition("half_open");
      launch();
    }, settings.recoveryCooldownMs);
    timer.unref();
    ctx.cooldownTimer = timer;
    ctx.nextProbeAt = Date.now() + settings.recoveryCooldownMs;
  };

  /** One failure: the current worker dies, the budget is charged, a fresh worker is started. */
  const fail = (kind: PepFailure): void => {
    if (ctx.state !== "ready" && ctx.state !== "restarting" && ctx.state !== "half_open") {
      return;
    }
    if (ctx.live !== undefined) {
      void dispose(ctx.live);
      ctx.live = undefined;
    }
    ctx.consecutiveFailures += 1;
    ctx.lastFailure = kind;
    if (ctx.consecutiveFailures >= settings.maxConsecutiveFailures) {
      transition("broken");
      scheduleRecovery();
      return;
    }
    transition("restarting");
    ctx.respawns += 1;
    launch();
  };

  const call = <T>(
    live: Live,
    build: (seq: number) => InboundMessage,
    pick: (reply: ReplyMessage) => T | undefined,
  ): CallOutcome<T> => {
    if (Atomics.load(live.signal, 0) === SIGNAL.exited) {
      return { ok: false, failure: "worker_exit" };
    }
    Atomics.store(live.signal, 0, SIGNAL.waiting);
    ctx.seq += 1;
    const seq = ctx.seq;
    try {
      live.rpc.postMessage(build(seq));
    } catch {
      return { ok: false, failure: "not_transferable" };
    }
    const waited = Atomics.wait(live.signal, 0, SIGNAL.waiting, settings.authorizeTimeoutMs);
    const reply = takeReply(live.rpc, seq);
    if (reply === undefined) {
      if (waited === "timed-out") {
        return { ok: false, failure: "deadline" };
      }
      return {
        ok: false,
        failure: Atomics.load(live.signal, 0) === SIGNAL.exited ? "worker_exit" : "invalid_reply",
      };
    }
    if (reply === "invalid") {
      return { ok: false, failure: "invalid_reply" };
    }
    const value = pick(reply);
    return value === undefined
      ? { ok: false, failure: "invalid_reply" }
      : { ok: true, value, poisoned: reply.poisoned };
  };

  const toCallBundle = (value: unknown): CallBundle =>
    isRecord(value) &&
    hasExactKeys(value, ["policies", "schema", "entities"]) &&
    value["schema"] === settings.bundle.schema &&
    samePolicies(value["policies"], settings.bundle.policies)
      ? { kind: "init", entities: value["entities"] }
      : { kind: "inline", value };

  const isInitBundle = (value: unknown): boolean =>
    isRecord(value) &&
    hasExactKeys(value, ["policies", "schema"]) &&
    value["schema"] === settings.bundle.schema &&
    samePolicies(value["policies"], settings.bundle.policies);

  const decide = (request: AuthzRequest, bundle: AuthorizationBundle): AuthzDecision => {
    const live = ctx.live;
    if (ctx.state !== "ready" || live === undefined) {
      return pepDeny([pepDiagnostic("engine_error", stateMessage(ctx.state))]);
    }
    const requestSnapshot = snapshotPlainData(request);
    if (!requestSnapshot.ok) {
      return pepDeny([
        pepDiagnostic("invalid_request", PEP_MESSAGES.notPlainData, {
          path: requestSnapshot.path,
        }),
      ]);
    }
    const bundleSnapshot = snapshotPlainData(bundle);
    if (!bundleSnapshot.ok) {
      return pepDeny([
        pepDiagnostic("invalid_bundle", PEP_MESSAGES.notPlainData, { path: bundleSnapshot.path }),
      ]);
    }
    const callBundle = toCallBundle(bundleSnapshot.value);
    const outcome = call(
      live,
      (seq) => ({ type: "authorize", seq, request: requestSnapshot.value, bundle: callBundle }),
      (reply) => (reply.type === "decision" ? reply.decision : undefined),
    );
    if (!outcome.ok) {
      if (outcome.failure === "not_transferable") {
        return pepDeny([pepDiagnostic("invalid_request", PEP_MESSAGES.notTransferable)]);
      }
      fail(outcome.failure);
      return pepDeny([pepDiagnostic("engine_error", failureMessage(outcome.failure))]);
    }
    if (outcome.poisoned) {
      fail("poisoned");
      return outcome.value.decision === "deny"
        ? outcome.value
        : pepDeny([pepDiagnostic("engine_error", PEP_MESSAGES.invalidReply)]);
    }
    if (!isCoherentDecision(outcome.value, policyIdsOf(callBundle, settings.bundle.policies))) {
      fail("invalid_reply");
      return pepDeny([pepDiagnostic("engine_error", PEP_MESSAGES.invalidReply)]);
    }
    ctx.consecutiveFailures = 0;
    return outcome.value;
  };

  const check = (bundle: ValidationBundle): ValidationResult => {
    const live = ctx.live;
    if (ctx.state !== "ready" || live === undefined) {
      return pepInvalid([pepDiagnostic("engine_error", stateMessage(ctx.state))]);
    }
    const snapshot = snapshotPlainData(bundle);
    if (!snapshot.ok) {
      return pepInvalid([
        pepDiagnostic("invalid_bundle", PEP_MESSAGES.notPlainData, { path: snapshot.path }),
      ]);
    }
    if (isInitBundle(snapshot.value)) {
      return initValidation;
    }
    const outcome = call(
      live,
      (seq) => ({ type: "validate", seq, bundle: snapshot.value }),
      (reply) => (reply.type === "validation" ? reply.result : undefined),
    );
    if (!outcome.ok) {
      if (outcome.failure === "not_transferable") {
        return pepInvalid([pepDiagnostic("invalid_bundle", PEP_MESSAGES.notTransferable)]);
      }
      fail(outcome.failure);
      return pepInvalid([pepDiagnostic("engine_error", failureMessage(outcome.failure))]);
    }
    if (outcome.poisoned) {
      fail("poisoned");
      return outcome.value.valid
        ? pepInvalid([pepDiagnostic("engine_error", PEP_MESSAGES.invalidReply)])
        : outcome.value;
    }
    if (!isCoherentValidation(outcome.value)) {
      fail("invalid_reply");
      return pepInvalid([pepDiagnostic("engine_error", PEP_MESSAGES.invalidReply)]);
    }
    ctx.consecutiveFailures = 0;
    return outcome.value;
  };

  // The hot path never throws: whatever escapes (a throwing Proxy trap inside the snapshot, a
  // closed port) is a fail-closed deny, as in policy-engine.
  const authorize = (request: AuthzRequest, bundle: AuthorizationBundle): AuthzDecision => {
    try {
      return decide(request, bundle);
    } catch {
      return pepDeny([pepDiagnostic("engine_error", PEP_MESSAGES.engineFailure)]);
    }
  };

  const validate = (bundle: ValidationBundle): ValidationResult => {
    try {
      return check(bundle);
    } catch {
      return pepInvalid([pepDiagnostic("engine_error", PEP_MESSAGES.engineFailure)]);
    }
  };

  const status = (): PepStatus => ({
    state: ctx.state,
    respawns: ctx.respawns,
    consecutiveFailures: ctx.consecutiveFailures,
    ...(ctx.lastFailure === undefined ? {} : { lastFailure: ctx.lastFailure }),
    halfOpenAttempts: ctx.halfOpenAttempts,
    ...(ctx.nextProbeAt === undefined ? {} : { nextProbeAt: ctx.nextProbeAt }),
  });

  const whenReady = (): Promise<void> =>
    ctx.state === "restarting" || ctx.state === "half_open"
      ? new Promise<void>((resolve) => {
          ctx.waiters.push(resolve);
        })
      : Promise.resolve();

  const close = (): Promise<void> => {
    ctx.closing ??= (async (): Promise<void> => {
      const live = ctx.live;
      ctx.live = undefined;
      const pending = ctx.pending;
      ctx.pending = undefined;
      if (ctx.cooldownTimer !== undefined) {
        clearTimeout(ctx.cooldownTimer);
        ctx.cooldownTimer = undefined;
      }
      ctx.nextProbeAt = undefined;
      transition("closed");
      // A spawn still in flight is abandoned; its rejection reaches `fail`, a no-op once closed.
      pending?.();
      if (live !== undefined) {
        await dispose(live);
      }
    })();
    return ctx.closing;
  };

  attach(first.live);
  return Object.freeze({ info, authorize, validate, status, whenReady, close });
}

/**
 * Creates the worker-backed PDP. Throws `PepError("invalid_config")` synchronously for a
 * malformed config; rejects with `invalid_config` ("bundle") when the worker's Cedar rejects the
 * bundle and with `worker_unavailable` when no worker reaches `ready`.
 */
export function createEnforcementPdp(config: PepConfig): Promise<EnforcementPdp> {
  return start(parseConfig(config));
}
