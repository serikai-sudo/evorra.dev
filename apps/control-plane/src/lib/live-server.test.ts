import type { PepStatus } from "@mcpshield/pep";
import { describe, expect, it } from "vitest";

import {
  counterTotal,
  counterView,
  endpointStatus,
  manifestView,
  mechanismRows,
  runningFor,
} from "./live-server";
import type { LiveMcpServer, LiveServerOutcome } from "./mcp-server";
import { createInMemoryMetricsSink, METRIC_LABEL_VALUES } from "./metrics-sink";

/**
 * What the screen says about the running composition, against compositions a test builds.
 *
 * The whole point is that no number here is derived from anything but the composition: a tile that
 * invented a rate or a latency would be the one thing on that screen a regulator could not check.
 */

const KEY_ID = "f".repeat(32);
const SEALED = "2026-11-25T09:00:00.000Z";
const IR_ID = `ir-${"a".repeat(32)}`;

function status(overrides: Partial<PepStatus> = {}): PepStatus {
  return { state: "ready", respawns: 0, consecutiveFailures: 0, halfOpenAttempts: 0, ...overrides };
}

/** Only the fields this module reads; the rest of the composition is a worker and a pool. */
function composition(
  overrides: {
    readonly status?: PepStatus;
    readonly startedAt?: number;
    readonly mechanisms?: Partial<LiveMcpServer["mechanisms"]>;
    readonly tools?: unknown;
    readonly signed?: boolean;
  } = {},
): LiveMcpServer {
  return {
    pdp: { status: () => overrides.status ?? status() },
    startedAt: overrides.startedAt ?? 0,
    irId: IR_ID,
    mechanisms: {
      identity: true,
      manifest: true,
      audit: true,
      resilience: true,
      ...overrides.mechanisms,
    },
    evidence: {
      requirement: "Credit officers may read the dossier of clients in their own branch.",
      bundle: { policies: { "permit-0001": "permit(...);" }, schema: "" },
      manifest: {
        version: "tool-manifest-v1",
        producedAt: SEALED,
        specDigest: "d".repeat(64),
        spec: {
          version: "tool-manifest-v1",
          irId: IR_ID,
          cedarBundleDigest: "b".repeat(64),
          tools: overrides.tools ?? [
            {
              tool: "credit-dossier-read",
              implId: "demo-credit-dossier-read",
              version: "1.0.0",
              arguments: [
                { name: "clientId", type: "string", required: true },
                { name: "scopes", type: "set<string>", required: false },
              ],
              endpoints: [
                {
                  id: "core",
                  host: "core-banking.internal",
                  port: 443,
                  protocol: "https",
                  zone: "internal",
                },
              ],
              effects: [
                { dataset: "dossiers", operation: "read", columns: ["client_id", "branch"] },
              ],
            },
            {
              tool: "fx-rates",
              implId: "demo-fx-rates",
              version: "1.0.0",
              arguments: [],
              endpoints: [],
              effects: [],
            },
          ],
        },
        ...(overrides.signed === false
          ? {}
          : { signature: { algorithm: "ed25519", keyId: KEY_ID, value: "AA==" } }),
      },
    },
  } as unknown as LiveMcpServer;
}

describe("how long it has been running", () => {
  it("rounds to whole minutes, then to hours", () => {
    expect(runningFor(0, 0)).toBe("less than a minute");
    expect(runningFor(0, 59_999)).toBe("less than a minute");
    expect(runningFor(0, 60_000)).toBe("1 min");
    expect(runningFor(0, 59 * 60_000)).toBe("59 min");
    expect(runningFor(0, 60 * 60_000)).toBe("1 h 0 min");
    expect(runningFor(0, 150 * 60_000)).toBe("2 h 30 min");
  });

  it("answers nothing rather than a negative or a nonsense figure", () => {
    for (const [started, now] of [
      [1_000, 0],
      [Number.NaN, 0],
      [0, Number.NaN],
      [0, Number.POSITIVE_INFINITY],
    ] as const) {
      expect(runningFor(started, now), `${String(started)} ${String(now)}`).toBeUndefined();
    }
  });
});

/** The composition, wrapped as the outcome the page reads. */
function running(composed: LiveMcpServer): LiveServerOutcome {
  return { kind: "running", live: composed };
}

describe("the endpoint's state", () => {
  it("tells a build in flight from a build that refused", () => {
    // These are not the same thing, and collapsing them had the screen promising an endpoint that
    // was never coming, on every two-second refresh, for the life of the process.
    const building = endpointStatus({ kind: "building" }, 0);
    expect(building.state).toBe("building");
    expect(building.serving).toBe(false);
    expect(building.runningFor).toBeUndefined();

    const failed = endpointStatus({ kind: "failed", code: "identity_invalid" }, 0);
    expect(failed.state).toBe("unavailable");
    expect(failed.tone).toBe("err");
    expect(failed.serving).toBe(false);
    expect(failed.detail).toContain("A refresh will not change this");
  });

  it("names the step that refused, for every code the build can return", () => {
    const codes = [
      "database_absent",
      "database_invalid",
      "config_invalid",
      "identity_invalid",
      "evidence_invalid",
      "policy_lift_failed",
      "policy_lowering_failed",
      "policy_compile_failed",
      "policy_mismatch",
      "manifest_build_failed",
      "manifest_seal_failed",
      "manifest_digest_mismatch",
      "worker_unavailable",
      "server_config_refused",
      "composition_failed",
    ] as const;
    const seen = new Set<string>();
    for (const code of codes) {
      const detail = endpointStatus({ kind: "failed", code }, 0).detail ?? "";
      expect(detail.length, code).toBeGreaterThan(20);
      // Each code gets its own sentence, so the operator learns which step refused.
      expect(seen.has(detail), code).toBe(false);
      seen.add(detail);
    }
  });

  it("reads every state the worker can be in", () => {
    for (const [state, label] of [
      ["ready", "serving"],
      ["restarting", "restarting"],
      ["half_open", "recovering"],
      ["broken", "not serving"],
      ["closed", "closed"],
    ] as const) {
      const read = endpointStatus(running(composition({ status: status({ state }) })), 0);
      expect(read.state, state).toBe(state);
      expect(read.label, state).toBe(label);
    }
  });

  it("names every failure the worker can report, and only while it is not serving", () => {
    for (const failure of [
      "deadline",
      "worker_exit",
      "worker_error",
      "resource_limit",
      "poisoned",
      "invalid_reply",
      "startup_failed",
    ] as const) {
      const read = endpointStatus(
        running(composition({ status: status({ state: "broken", lastFailure: failure }) })),
        0,
      );
      expect(read.detail, failure).toBeDefined();
      expect(read.detail?.length, failure).toBeGreaterThan(0);
    }
    // A worker that recovered carries its last failure for the record; the pill says serving and
    // the line does not relitigate it.
    const recovered = endpointStatus(
      running(
        composition({ status: status({ state: "ready", lastFailure: "deadline", respawns: 2 }) }),
      ),
      0,
    );
    expect(recovered.detail).toBe("2 restarts so far");
  });

  it("says when the next recovery attempt is due, and nothing once it is past", () => {
    const due = endpointStatus(
      running(composition({ status: status({ state: "broken", nextProbeAt: 30_000 }) })),
      0,
    );
    expect(due.detail).toContain("next attempt in 30 s");
    const past = endpointStatus(
      running(composition({ status: status({ state: "broken", nextProbeAt: 10 }) })),
      30_000,
    );
    expect(past.detail).toContain("composed");
    expect(past.detail).not.toContain("next attempt");
  });

  it("reports an uptime only while it is actually serving", () => {
    expect(endpointStatus(running(composition({ startedAt: 0 })), 5 * 60_000).runningFor).toBe(
      "5 min",
    );
    // A worker that went down hours ago must not read "serving for 3 h" beside a pill that says it
    // is not serving. The time it was composed is a different sentence, and it goes in the detail.
    for (const state of ["restarting", "half_open", "broken", "closed"] as const) {
      const read = endpointStatus(
        running(composition({ startedAt: 0, status: status({ state }) })),
        3 * 60 * 60_000,
      );
      expect(read.runningFor, state).toBeUndefined();
      expect(read.serving, state).toBe(false);
      expect(read.detail, state).toContain("composed 3 h 0 min ago");
    }
  });
});

describe("the signed manifest", () => {
  it("shows the manifest's own tools, in the manifest's order", () => {
    const view = manifestView(composition());
    expect(view.tools.map((tool) => tool.tool)).toEqual(["credit-dossier-read", "fx-rates"]);
    expect(view.tools[0]?.implementation).toBe("demo-credit-dossier-read@1.0.0");
    expect(view.tools[0]?.arguments).toEqual(["clientId: string", "scopes: set<string>?"]);
    expect(view.tools[0]?.endpoints).toEqual(["core-banking.internal:443/https · internal"]);
    expect(view.tools[0]?.effects).toEqual(["read dossiers (client_id, branch)"]);
    expect(view.keyId).toBe(KEY_ID);
    expect(view.sealedAt).toBe(SEALED);
    expect(view.irId).toBe(IR_ID);
  });

  it("shows a tool that declares nothing as declaring nothing", () => {
    const view = manifestView(composition());
    expect(view.tools[1]?.arguments).toEqual([]);
    expect(view.tools[1]?.endpoints).toEqual([]);
    expect(view.tools[1]?.effects).toEqual([]);
  });

  it("cannot show a tool the manifest does not list", () => {
    const view = manifestView(composition({ tools: [] }));
    expect(view.tools).toEqual([]);
  });

  it("says so when the manifest carries no signature", () => {
    expect(manifestView(composition({ signed: false })).keyId).toBeUndefined();
  });

  it("is frozen and derived the same way every time", () => {
    const first = manifestView(composition());
    expect(Object.isFrozen(first)).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(manifestView(composition()))).toBe(JSON.stringify(first));
    }
  });
});

describe("the four mechanisms", () => {
  it("name the domain each one closes, and none that nothing enforces", () => {
    const rows = mechanismRows(running(composition()));
    expect(rows.map((row) => row.domain)).toEqual(["05", "06", "22", "15"]);
    expect(rows.every((row) => row.configured === "yes")).toBe(true);
    // Domain 20 is the operator contour: it exists as primitives and the server does not use it,
    // so it must not appear here at all.
    expect(rows.map((row) => row.domain)).not.toContain("20");
  });

  it("say unknown while the build is in flight, and no once it refused", () => {
    // "not configured" during a build would be a claim about an endpoint that does not exist yet.
    expect(mechanismRows({ kind: "building" }).every((row) => row.configured === "unknown")).toBe(
      true,
    );
    expect(
      mechanismRows({ kind: "failed", code: "worker_unavailable" }).every(
        (row) => row.configured === "no",
      ),
    ).toBe(true);
  });

  it("say configured, not standing, so a dead worker cannot read as protected", () => {
    // The flags are set once at compose time. With the worker broken they are still configured and
    // nothing is being enforced, and only the state can say the second half.
    const broken = running(composition({ status: status({ state: "broken" }) }));
    expect(mechanismRows(broken).every((row) => row.configured === "yes")).toBe(true);
    expect(endpointStatus(broken, 0).serving).toBe(false);
  });

  it("read only a literal true, so a getter or a prototype attests nothing", () => {
    const prototyped = {
      ...composition(),
      mechanisms: Object.create({
        identity: true,
        manifest: true,
        audit: true,
        resilience: true,
      }) as LiveMcpServer["mechanisms"],
    };
    expect(mechanismRows(running(prototyped)).every((row) => row.configured === "no")).toBe(true);
  });
});

describe("the counters", () => {
  it("shows every declared label value, at zero when nothing happened", () => {
    const { snapshot } = createInMemoryMetricsSink();
    const view = counterView(snapshot());
    expect(view.admitted.map((row) => row.label)).toEqual([...METRIC_LABEL_VALUES.methods]);
    expect(view.rejected.map((row) => row.label)).toEqual([...METRIC_LABEL_VALUES.reasons]);
    expect(view.outcomes.map((row) => row.label)).toEqual([...METRIC_LABEL_VALUES.outcomes]);
    expect(counterTotal(view.admitted)).toBe(0);
    expect(counterTotal(view.outcomes)).toBe(0);
  });

  it("sums what the sink counted", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter("requests_admitted_total", { method: "tools/call" }, 3);
    sink.counter("requests_admitted_total", { method: "tools/list" }, 2);
    sink.counter("requests_rejected_total", { method: "tools/call", reason: "quota_exceeded" }, 1);
    sink.counter("upstream_outcome_total", { result: "ok" }, 4);
    sink.counter("upstream_outcome_total", { result: "upstream_timeout" }, 1);
    sink.counter("inflight_current", { method: "tools/call" }, 1);
    const view = counterView(snapshot());
    expect(counterTotal(view.admitted)).toBe(5);
    expect(counterTotal(view.rejected)).toBe(1);
    expect(counterTotal(view.inFlight)).toBe(1);
    expect(view.outcomes.find((row) => row.label === "ok")?.value).toBe(4);
    expect(view.outcomes.find((row) => row.label === "upstream_timeout")?.value).toBe(1);
  });

  it("cannot show a label the sink was never allowed to record", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    // The sink replaces an undeclared label value with `[invalid]`, so a caller's own string can
    // never become a row here. The view shows the declared values and nothing else.
    sink.counter(
      "requests_rejected_total",
      { method: "tools/call", reason: "4111111111111111" },
      9,
    );
    const view = counterView(snapshot());
    expect(view.rejected.map((row) => row.label)).toEqual([...METRIC_LABEL_VALUES.reasons]);
    expect(JSON.stringify(view)).not.toContain("4111");
    expect(counterTotal(view.rejected)).toBe(0);
  });

  it("ignores a family it does not know, and a snapshot with none of them", () => {
    expect(counterTotal(counterView([]).admitted)).toBe(0);
    expect(
      counterTotal(
        counterView([
          {
            name: "something_else_total",
            kind: "counter",
            help: "",
            samples: [{ labels: {}, value: 5 }],
          },
        ]).admitted,
      ),
    ).toBe(0);
  });

  it("does not count a policy deny, because nothing counts one", () => {
    // `denyBeforePdp` and `deny` in the factory touch no recorder. A refusal is in the audit chain
    // and in none of these numbers, and a tile reading "blocked" from `upstream_outcome_total`
    // would be counting upstream failures and calling them refusals.
    const { snapshot } = createInMemoryMetricsSink();
    const view = counterView(snapshot());
    expect(JSON.stringify(view)).not.toContain("denied");
    expect(view.outcomes.map((row) => row.label)).not.toContain("deny");
  });
});
