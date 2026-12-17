import type { AdmissionOutcome, AuthzDecision, PolicyEngine } from "@mcpshield/policy-engine";
import { beforeAll, describe, expect, it } from "vitest";

// The orchestrator's own routing, read from its source: the package does not export it, and this
// table is what keeps the screen's copy of it honest.
import { mapPdpToOutcome } from "../../../../packages/admission/src/orchestrator";
import { admissionEngine, mintSignalId, reevaluate } from "./admission-engine";
import {
  ADMISSION_FILTERS,
  ADMISSION_TABS,
  DEFAULT_TAB,
  MANUAL_REFUSAL_TEXT,
  PROVISION_FAILURE_TEXT,
  RUN_DEFERRED_TEXT,
  RUN_REFUSAL_TEXT,
  SIGNAL_KIND_LABEL,
  SIGNAL_KINDS,
  STATUS_LABEL,
  STATUS_TONE,
  admissionsHref,
  ageText,
  entityAttrsOf,
  isOpen,
  mayRunPipeline,
  parseApplicationId,
  parseFilter,
  parseSearch,
  parseTab,
  payloadText,
  queueStatus,
  routingOf,
  signalKindLabel,
  signalStatus,
  signalTone,
  type SignalRow,
} from "./admissions-view";

const APP = "app_AAAAAAAAAAAAAAAAAAAAAA";
const NOW = Date.UTC(2026, 11, 14, 12, 0, 0);
const OUTCOMES: readonly AdmissionOutcome[] = [
  "match",
  "no_match",
  "inconclusive",
  "error",
  "unknown",
];
const DOMAIN_OUTCOMES: readonly AdmissionOutcome[] = [
  "corporate",
  "free_webmail",
  "disposable",
  "inconclusive",
  "error",
  "unknown",
];

let engine: PolicyEngine;

beforeAll(async () => {
  engine = await admissionEngine();
});

function signal(overrides: Partial<SignalRow> = {}): SignalRow {
  return {
    id: "sig_AAAAAAAAAAAAAAAAAAAAAA",
    signalKind: "kz_bvu_registry",
    outcome: "match",
    payload: { bin: "971240001315" },
    source: "kz_bvu_registry:2026-12-12",
    collectedAt: new Date(NOW - 60_000),
    expiresAt: new Date(NOW + 60_000),
    supersededAt: null,
    ...overrides,
  };
}

describe("routing mirrors the orchestrator on the real engine", () => {
  const triples = OUTCOMES.flatMap((kz) =>
    OUTCOMES.flatMap((ofac) => DOMAIN_OUTCOMES.map((email) => [kz, ofac, email] as const)),
  );

  it("covers all 150 triples", () => {
    expect(triples).toHaveLength(150);
  });

  it.each(triples)("kz %s, ofac %s, email %s", (kz, ofac, email) => {
    const decision = reevaluate(
      engine,
      APP,
      "evorra",
      {
        bin: "971240001315",
        country: "KZ",
        kzBvuOutcome: kz,
        ofacOutcome: ofac,
        emailDomainOutcome: email,
      },
      NOW,
    );
    const routed = routingOf(decision, ofac);
    expect(routed).toEqual(mapPdpToOutcome(decision, ofac));
    if (kz === "match" && ofac === "no_match" && email === "corporate") {
      expect(routed).toEqual({ kind: "decided", outcome: "auto_approve" });
      expect(decision.reasons).toEqual(["admission-example"]);
    } else if (ofac === "match") {
      expect(routed).toEqual({ kind: "decided", outcome: "auto_decline" });
    } else {
      expect(routed).toEqual({ kind: "deferred", reason: "incomplete_signals" });
    }
  });

  it("treats an error, or an allow that names no rule, as untrustworthy", () => {
    const withError: AuthzDecision = {
      decision: "deny",
      reasons: [],
      errors: [{ code: "evaluation_error", severity: "error", message: "x" }],
    };
    const bareAllow: AuthzDecision = { decision: "allow", reasons: [], errors: [] };
    for (const decision of [withError, bareAllow]) {
      expect(routingOf(decision, "match")).toEqual({ kind: "deferred", reason: "pdp_error" });
      expect(routingOf(decision, "match")).toEqual(mapPdpToOutcome(decision, "match"));
    }
  });
});

describe("entity attributes from the readings on record", () => {
  const application = { orgIdentifierValue: "971240001315", orgCountry: "KZ" };

  const ofac = signal({ id: "sig_B", signalKind: "ofac_sdn", outcome: "no_match" });
  const domain = signal({ id: "sig_C", signalKind: "email_domain", outcome: "corporate" });

  it("takes the fresh reading of each of the three kinds", () => {
    expect(entityAttrsOf(application, [signal(), ofac, domain], NOW)).toEqual({
      bin: "971240001315",
      country: "KZ",
      kzBvuOutcome: "match",
      ofacOutcome: "no_match",
      emailDomainOutcome: "corporate",
    });
  });

  it.each([["free_webmail"], ["disposable"]])(
    "passes a %s classification through as the email outcome",
    (outcome) => {
      const attrs = entityAttrsOf(application, [signal(), ofac, { ...domain, outcome }], NOW);
      expect(attrs?.emailDomainOutcome).toBe(outcome);
    },
  );

  it("is undefined when a kind has no fresh reading", () => {
    expect(entityAttrsOf(application, [signal()], NOW)).toBeUndefined();
    expect(
      entityAttrsOf(
        application,
        [signal(), domain, signal({ signalKind: "ofac_sdn", expiresAt: new Date(NOW) })],
        NOW,
      ),
    ).toBeUndefined();
    expect(
      entityAttrsOf(
        application,
        [signal(), domain, signal({ signalKind: "ofac_sdn", supersededAt: new Date(NOW - 1) })],
        NOW,
      ),
    ).toBeUndefined();
  });

  it("is undefined for an application screened before the contact-domain collector existed", () => {
    expect(entityAttrsOf(application, [signal(), ofac], NOW)).toBeUndefined();
    expect(
      entityAttrsOf(application, [signal(), ofac, { ...domain, expiresAt: new Date(NOW) }], NOW),
    ).toBeUndefined();
  });

  it("reads an outcome the collectors never emit as unknown", () => {
    const attrs = entityAttrsOf(application, [signal({ outcome: "maybe" }), ofac, domain], NOW);
    expect(attrs?.kzBvuOutcome).toBe("unknown");
  });

  it("labels every kind, and a kind it does not know by its own name", () => {
    expect(Object.keys(SIGNAL_KIND_LABEL)).toEqual([...SIGNAL_KINDS]);
    expect(SIGNAL_KINDS).toEqual(["kz_bvu_registry", "ofac_sdn", "email_domain"]);
    expect(signalKindLabel("email_domain")).toBe("Contact email domain");
    expect(signalKindLabel("email_mx")).toBe("email_mx");
  });

  it("tones the contact-domain outcomes: corporate ok, free webmail info, disposable warn", () => {
    expect(signalTone("corporate")).toBe("ok");
    expect(signalTone("free_webmail")).toBe("info");
    expect(signalTone("disposable")).toBe("warn");
    expect(signalTone("match")).toBe("info");
    expect(signalTone("no_match")).toBe("neutral");
    // None of them reads as a refusal: none of them can refuse an application.
    for (const outcome of ["corporate", "free_webmail", "disposable"]) {
      expect(signalTone(outcome)).not.toBe("err");
    }
  });

  it("names a signal's standing", () => {
    expect(signalStatus(signal(), NOW)).toBe("active");
    expect(signalStatus(signal({ expiresAt: new Date(NOW) }), NOW)).toBe("expired");
    expect(signalStatus(signal({ supersededAt: new Date(NOW) }), NOW)).toBe("superseded");
  });
});

describe("the queue", () => {
  it("tells deferred from collecting by whether readings exist", () => {
    expect(queueStatus({ state: "collecting", decisionOutcome: null, liveSignals: 2 })).toBe(
      "deferred",
    );
    expect(queueStatus({ state: "collecting", decisionOutcome: null, liveSignals: 0 })).toBe(
      "collecting",
    );
    expect(queueStatus({ state: "submitted", decisionOutcome: null, liveSignals: 0 })).toBe(
      "collecting",
    );
    expect(
      queueStatus({ state: "decided", decisionOutcome: "manual_approve", liveSignals: 2 }),
    ).toBe("manual_approve");
    expect(
      queueStatus({ state: "provisioned", decisionOutcome: "auto_approve", liveSignals: 0 }),
    ).toBe("provisioned");
    expect(queueStatus({ state: "archived", decisionOutcome: null, liveSignals: 0 })).toBe(
      "archived",
    );
  });

  it("does not invent an outcome the register cannot hold", () => {
    expect(
      queueStatus({ state: "decided", decisionOutcome: null, liveSignals: 0 }),
    ).toBeUndefined();
    expect(
      queueStatus({ state: "nonsense", decisionOutcome: null, liveSignals: 0 }),
    ).toBeUndefined();
  });

  it("gives every status a label and a tone, approvals green and refusals red", () => {
    expect(Object.keys(STATUS_LABEL).sort()).toEqual(Object.keys(STATUS_TONE).sort());
    expect(STATUS_TONE.auto_approve).toBe("ok");
    expect(STATUS_TONE.manual_approve).toBe("ok");
    expect(STATUS_TONE.auto_decline).toBe("err");
    expect(STATUS_TONE.manual_decline).toBe("err");
    expect(STATUS_TONE.deferred).toBe("warn");
  });

  it("writes an age in the largest whole unit", () => {
    expect(ageText(new Date(NOW - 59_000), NOW)).toBe("0m");
    expect(ageText(new Date(NOW - 12 * 60_000), NOW)).toBe("12m");
    expect(ageText(new Date(NOW - 3 * 3_600_000), NOW)).toBe("3h");
    expect(ageText(new Date(NOW - 5 * 86_400_000), NOW)).toBe("5d");
    expect(ageText(new Date(NOW + 60_000), NOW)).toBe("0m");
    expect(ageText(null, NOW)).toBe("n/a");
  });
});

describe("the address", () => {
  it("reads only what it knows from the query string", () => {
    expect(parseFilter("deferred")).toBe("deferred");
    expect(parseFilter("everything")).toBe("all");
    expect(parseFilter(undefined)).toBe("all");
    expect(parseTab("signals")).toBe("signals");
    expect(parseTab("<script>")).toBe(DEFAULT_TAB);
    expect(DEFAULT_TAB).toBe("pdp");
    expect(parseApplicationId(APP)).toBe(APP);
    for (const bad of ["app_short", `${APP}x`, "sig_AAAAAAAAAAAAAAAAAAAAAA", 42, undefined]) {
      expect(parseApplicationId(bad)).toBeUndefined();
    }
  });

  it("keeps the search to printable words", () => {
    expect(parseSearch("  Kaspi ")).toBe("Kaspi");
    expect(parseSearch("971240001315")).toBe("971240001315");
    expect(parseSearch("a@bank.kz")).toBe("a@bank.kz");
    for (const bad of ["", "   ", "50%", "a\\b", "x".repeat(65), "a‮b", "';--"]) {
      expect(parseSearch(bad)).toBeUndefined();
    }
  });

  it("leaves defaults out of a link", () => {
    expect(admissionsHref({})).toBe("/admissions");
    expect(admissionsHref({ filter: "all", tab: "pdp" })).toBe("/admissions");
    expect(admissionsHref({ id: APP, tab: "signals", filter: "deferred", q: "Kaspi" })).toBe(
      `/admissions?filter=deferred&q=Kaspi&id=${APP}&tab=signals`,
    );
  });

  it("lists the chips and tabs of the design, in order", () => {
    expect(ADMISSION_FILTERS).toEqual(["all", "deferred", "collecting", "approved"]);
    expect(ADMISSION_TABS).toEqual(["overview", "signals", "pdp", "actions", "audit"]);
  });
});

describe("copy", () => {
  it("has a sentence for every refusal and deferral", () => {
    expect(Object.keys(RUN_REFUSAL_TEXT).sort()).toEqual(
      [
        "application_not_collecting",
        "application_not_found",
        "forbidden",
        "invalid_input",
        "unavailable",
      ].sort(),
    );
    expect(Object.keys(RUN_DEFERRED_TEXT).sort()).toEqual(
      ["collector_unavailable", "incomplete_signals", "non_kz_identifier", "pdp_error"].sort(),
    );
    expect(Object.keys(MANUAL_REFUSAL_TEXT).sort()).toEqual(
      [
        "already_decided",
        "forbidden",
        "invalid_input",
        "not_collecting",
        "not_found",
        "unavailable",
      ].sort(),
    );
  });

  it("says the workspace is missing for every way the pipeline's door can refuse", () => {
    expect(Object.keys(PROVISION_FAILURE_TEXT).sort()).toEqual(
      [
        "invalid_input",
        "not_auto_approval",
        "not_decided",
        "not_found",
        "slug_taken",
        "unavailable",
      ].sort(),
    );
    for (const text of Object.values(PROVISION_FAILURE_TEXT)) {
      expect(text).toMatch(/^Auto-approved, but the workspace was not created: /u);
      expect(text).not.toMatch(/app_|platform:|sqlstate/iu);
    }
    expect(Object.isFrozen(PROVISION_FAILURE_TEXT)).toBe(true);
  });

  it("indents a payload and cuts a long one", () => {
    expect(payloadText({ a: 1 })).toBe('{\n  "a": 1\n}');
    expect(payloadText(undefined)).toBe("null");
    const long = payloadText({ text: "x".repeat(10_000) });
    expect(long.length).toBeLessThan(4200);
    expect(long.endsWith("…")).toBe(true);
    const cycle: Record<string, unknown> = {};
    cycle["self"] = cycle;
    expect(payloadText(cycle)).toBe("(unreadable)");
  });

  it("mints a signal id the register accepts", () => {
    expect(mintSignalId()).toMatch(/^sig_[A-Za-z0-9_-]{22}$/u);
    expect(mintSignalId(() => Buffer.alloc(16))).toBe("sig_AAAAAAAAAAAAAAAAAAAAAA");
  });
});

describe("mayRunPipeline", () => {
  it("offers the pipeline on an open application, and on a policy approval with no workspace", () => {
    const outcomes = [null, "auto_approve", "auto_decline", "manual_approve", "manual_decline"];
    const states = ["submitted", "collecting", "decided", "provisioned", "archived"];
    const offered: string[] = [];
    for (const state of states) {
      for (const decisionOutcome of outcomes) {
        if (mayRunPipeline({ state, decisionOutcome })) {
          offered.push(`${state}/${String(decisionOutcome)}`);
        }
      }
    }
    expect(offered).toEqual([
      "collecting/null",
      "collecting/auto_approve",
      "collecting/auto_decline",
      "collecting/manual_approve",
      "collecting/manual_decline",
      "decided/auto_approve",
    ]);
  });

  it("leaves a person's decision to a person: the manual cards stay on isOpen alone", () => {
    expect(isOpen("decided")).toBe(false);
    expect(mayRunPipeline({ state: "decided", decisionOutcome: "manual_approve" })).toBe(false);
    expect(mayRunPipeline({ state: "provisioned", decisionOutcome: "auto_approve" })).toBe(false);
  });
});
