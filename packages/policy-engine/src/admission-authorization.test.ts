import { describe, expect, it } from "vitest";

import { ADMISSION_EXAMPLE_POLICY } from "./admission-example-policy";
import { buildAdmissionSchemaV1 } from "./admission-schema-v1";
import { createPolicyEngine } from "./engine";
import { buildAuthzSchemaV1 } from "./schema-v1";
import type {
  AdmissionAuthzRequest,
  AdmissionOutcome,
  ApplicationEntity,
  AuthorizationBundle,
  AuthzRequest,
  Entity,
  PlatformEntity,
} from "./types";

/**
 * The admission model v1 through the one engine the tool-call model uses. Every expected code
 * below was measured against the pinned Cedar build before it was written down.
 */

const engine = await createPolicyEngine();

const POLICY_ID = "admission-0001";
const POLICIES = { [POLICY_ID]: ADMISSION_EXAMPLE_POLICY };
const SCHEMA = buildAdmissionSchemaV1();

function application(attrs: Partial<ApplicationEntity["attrs"]> = {}): ApplicationEntity {
  return {
    uid: { type: "Application", id: "app-0001" },
    attrs: {
      bin: "123456789012",
      country: "KZ",
      kzBvuOutcome: "match",
      ofacOutcome: "no_match",
      emailDomainOutcome: "corporate",
      ...attrs,
    },
  };
}

const PLATFORM: PlatformEntity = {
  uid: { type: "Platform", id: "evorra-prod" },
  attrs: { deploymentId: "evorra-prod" },
};

const REQUEST: AdmissionAuthzRequest = {
  principal: { type: "Application", id: "app-0001" },
  action: "approveAdmission",
  resource: { type: "Platform", id: "evorra-prod" },
  context: { snapshotDate: "2026-12-13" },
};

function bundle(entities: readonly Entity[], schema = SCHEMA): AuthorizationBundle {
  return { policies: POLICIES, schema, entities };
}

/** Feeds a request the types forbid, the way an untrusted caller would. */
function untrustedRequest(value: unknown): AuthzRequest {
  return value as AuthzRequest;
}

/** Feeds an entity the types forbid, the way an untrusted caller would. */
function untrustedEntity(value: unknown): Entity {
  return value as Entity;
}

function codes(decision: ReturnType<typeof engine.authorize>): [string, string | undefined][] {
  return decision.errors.map((error) => [error.code, error.path]);
}

const ALLOW = { decision: "allow", reasons: [POLICY_ID], errors: [] };
const POLICY_DENY = { decision: "deny", reasons: [], errors: [] };

describe("admission: validate", () => {
  it("accepts the example policy against the admission schema", () => {
    expect(engine.validate({ policies: POLICIES, schema: SCHEMA })).toEqual({
      valid: true,
      errors: [],
      warnings: [],
    });
  });

  it("rejects the example policy against the tool-call schema, which has no Application", () => {
    const result = engine.validate({ policies: POLICIES, schema: buildAuthzSchemaV1({}) });
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => [error.code, error.policyId])).toEqual([
      ["policy_validation_error", POLICY_ID],
      ["policy_validation_error", POLICY_ID],
      ["policy_validation_error", POLICY_ID],
    ]);
  });
});

describe("admission: decisions", () => {
  it("allows when the registry matched, the sanctions list did not and the domain is corporate", () => {
    expect(engine.authorize(REQUEST, bundle([application(), PLATFORM]))).toEqual(ALLOW);
  });

  it.each<AdmissionOutcome | "maybe">([
    "free_webmail",
    "disposable",
    "inconclusive",
    "error",
    "unknown",
    "maybe",
  ])("denies by policy when emailDomainOutcome is %j, with clean kz and ofac", (outcome) => {
    expect(
      engine.authorize(REQUEST, bundle([application({ emailDomainOutcome: outcome }), PLATFORM])),
    ).toEqual(POLICY_DENY);
  });

  /**
   * The whole matrix the three collectors can produce, plus the failure outcomes: exactly one
   * combination of the 4 × 4 × 5 = 80 is an allow.
   */
  it("allows exactly one combination of kz x ofac x email outcomes", () => {
    const lookups = ["match", "no_match", "inconclusive", "error"] as const;
    const domains = ["corporate", "free_webmail", "disposable", "inconclusive", "error"] as const;
    const allowed: string[] = [];
    for (const kzBvuOutcome of lookups) {
      for (const ofacOutcome of lookups) {
        for (const emailDomainOutcome of domains) {
          const decision = engine.authorize(
            REQUEST,
            bundle([application({ kzBvuOutcome, ofacOutcome, emailDomainOutcome }), PLATFORM]),
          );
          expect(decision.errors).toEqual([]);
          if (decision.decision === "allow") {
            allowed.push(`${kzBvuOutcome}/${ofacOutcome}/${emailDomainOutcome}`);
          } else {
            expect(decision).toEqual(POLICY_DENY);
          }
        }
      }
    }
    expect(allowed).toEqual(["match/no_match/corporate"]);
  });

  it.each<AdmissionOutcome | "maybe">(["no_match", "inconclusive", "error", "unknown", "maybe"])(
    "denies by policy when kzBvuOutcome is %j",
    (outcome) => {
      expect(
        engine.authorize(REQUEST, bundle([application({ kzBvuOutcome: outcome }), PLATFORM])),
      ).toEqual(POLICY_DENY);
    },
  );

  it.each<AdmissionOutcome | "maybe">(["match", "inconclusive", "error", "unknown", "maybe"])(
    "denies by policy when ofacOutcome is %j",
    (outcome) => {
      expect(
        engine.authorize(REQUEST, bundle([application({ ofacOutcome: outcome }), PLATFORM])),
      ).toEqual(POLICY_DENY);
    },
  );

  it("denies when both signals are inverted", () => {
    expect(
      engine.authorize(
        REQUEST,
        bundle([application({ kzBvuOutcome: "no_match", ofacOutcome: "match" }), PLATFORM]),
      ),
    ).toEqual(POLICY_DENY);
  });

  it("compares outcomes exactly: no case folding, no trimming", () => {
    for (const kzBvuOutcome of ["Match", "MATCH", " match", "match "]) {
      expect(engine.authorize(REQUEST, bundle([application({ kzBvuOutcome }), PLATFORM]))).toEqual(
        POLICY_DENY,
      );
    }
    for (const emailDomainOutcome of ["Corporate", "CORPORATE", " corporate", "corporate "]) {
      expect(
        engine.authorize(REQUEST, bundle([application({ emailDomainOutcome }), PLATFORM])),
      ).toEqual(POLICY_DENY);
    }
  });

  it("does not read bin, country or snapshotDate: any well-formed value allows", () => {
    expect(
      engine.authorize(
        { ...REQUEST, context: { snapshotDate: "not-a-date" } },
        bundle([application({ bin: "x", country: "Қазақстан" }), PLATFORM]),
      ),
    ).toEqual(ALLOW);
  });

  it("is deterministic: ten calls give the same decision", () => {
    const first = engine.authorize(REQUEST, bundle([application(), PLATFORM]));
    for (let i = 0; i < 10; i += 1) {
      expect(engine.authorize(REQUEST, bundle([PLATFORM, application()]))).toEqual(first);
    }
    expect(first).toEqual(ALLOW);
  });
});

describe("admission: fail-closed", () => {
  it("rejects an Agent principal on approveAdmission at the request boundary", () => {
    const decision = engine.authorize(
      untrustedRequest({ ...REQUEST, principal: { type: "Agent", id: "app-0001" } }),
      bundle([application(), PLATFORM]),
    );
    expect(decision.decision).toBe("deny");
    expect(codes(decision)).toEqual([["invalid_request", "principal.type"]]);
  });

  it("rejects a Platform principal on approveAdmission at the request boundary", () => {
    const decision = engine.authorize(
      untrustedRequest({ ...REQUEST, principal: PLATFORM.uid }),
      bundle([application(), PLATFORM]),
    );
    expect(codes(decision)).toEqual([["invalid_request", "principal.type"]]);
  });

  it("rejects invokeTool with an Application principal at the request boundary", () => {
    const decision = engine.authorize(
      untrustedRequest({ ...REQUEST, action: "invokeTool" }),
      bundle([application(), PLATFORM]),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.reasons).toEqual([]);
    expect(codes(decision)).toContainEqual(["invalid_request", "principal.type"]);
    expect(decision.errors.every((error) => error.code === "invalid_request")).toBe(true);
  });

  it("denies a duplicate Application uid", () => {
    const decision = engine.authorize(REQUEST, bundle([application(), application(), PLATFORM]));
    expect(decision.decision).toBe("deny");
    expect(codes(decision)).toEqual([["duplicate_entity", "entities.1"]]);
  });

  it("denies when the Application is missing from the store", () => {
    const decision = engine.authorize(REQUEST, bundle([PLATFORM]));
    expect(codes(decision)).toEqual([["unknown_entity", "principal"]]);
  });

  it("denies when the Platform is missing from the store", () => {
    const decision = engine.authorize(REQUEST, bundle([application()]));
    expect(codes(decision)).toEqual([["unknown_entity", "resource"]]);
  });

  it("rejects an extra context key", () => {
    const decision = engine.authorize(
      untrustedRequest({ ...REQUEST, context: { snapshotDate: "2026-12-13", hour: 10 } }),
      bundle([application(), PLATFORM]),
    );
    expect(codes(decision)).toEqual([["invalid_request", "context"]]);
  });

  it("rejects an extra Application attribute", () => {
    const extra = { ...application(), attrs: { ...application().attrs, risk: "low" } };
    const decision = engine.authorize(REQUEST, bundle([untrustedEntity(extra), PLATFORM]));
    expect(codes(decision)).toEqual([["invalid_bundle", "entities.0.attrs"]]);
  });

  it("rejects an Application missing an outcome", () => {
    const missing = {
      uid: application().uid,
      attrs: { bin: "123456789012", country: "KZ", kzBvuOutcome: "match" },
    };
    const decision = engine.authorize(REQUEST, bundle([untrustedEntity(missing), PLATFORM]));
    expect(codes(decision)).toEqual([["invalid_bundle", "entities.0"]]);
  });

  it("rejects an Application missing only the email domain outcome", () => {
    const missing = {
      uid: application().uid,
      attrs: { bin: "123456789012", country: "KZ", kzBvuOutcome: "match", ofacOutcome: "no_match" },
    };
    const decision = engine.authorize(REQUEST, bundle([untrustedEntity(missing), PLATFORM]));
    expect(decision.decision).toBe("deny");
    expect(codes(decision)).toEqual([["invalid_bundle", "entities.0"]]);
  });

  // Without the boundary check Cedar accepts all of these and the example policy allows: measured.
  it.each([
    ["bin", "1234\u0000"],
    ["bin", "12\t34"],
    ["country", "K‮Z"],
    ["kzBvuOutcome", "match​"],
    ["ofacOutcome", "no_match\u0085"],
    ["emailDomainOutcome", "corporate\u0000"],
    ["emailDomainOutcome", "corporate\u202e"],
    ["emailDomainOutcome", "corp\u200borate"],
  ] as const)("rejects %s carrying a control, bidi or invisible character", (field, value) => {
    const decision = engine.authorize(REQUEST, bundle([application({ [field]: value }), PLATFORM]));
    expect(decision.decision).toBe("deny");
    expect(codes(decision)).toEqual([["invalid_bundle", `entities.0.attrs.${field}`]]);
  });

  it("rejects a deploymentId or snapshotDate carrying an invisible character", () => {
    const platform = { ...PLATFORM, attrs: { deploymentId: "evorra﻿" } };
    expect(codes(engine.authorize(REQUEST, bundle([application(), platform])))).toEqual([
      ["invalid_bundle", "entities.1.attrs.deploymentId"],
    ]);
    expect(
      codes(
        engine.authorize(
          { ...REQUEST, context: { snapshotDate: "2026​-12-13" } },
          bundle([application(), PLATFORM]),
        ),
      ),
    ).toEqual([["invalid_request", "context.snapshotDate"]]);
  });

  it("never echoes an attribute value in a diagnostic", () => {
    const decision = engine.authorize(
      REQUEST,
      bundle([application({ bin: "SECRET-BIN\u0000" }), PLATFORM]),
    );
    expect(JSON.stringify(decision)).not.toContain("SECRET-BIN");
  });

  it("denies an admission request evaluated against the tool-call schema", () => {
    const decision = engine.authorize(
      REQUEST,
      bundle([application(), PLATFORM], buildAuthzSchemaV1({})),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.length).toBeGreaterThan(0);
    expect(decision.errors.every((error) => error.code === "policy_validation_error")).toBe(true);
  });

  it("denies a tool-call request evaluated against the admission bundle", () => {
    const decision = engine.authorize(
      {
        principal: { type: "Agent", id: "bot" },
        action: "invokeTool",
        resource: { type: "Tool", id: "transfer" },
        context: { branch: "almaty", hour: 10, dataClass: "pii", arguments: {} },
      },
      bundle([
        { uid: { type: "Agent", id: "bot" }, attrs: { labels: [] } },
        { uid: { type: "Tool", id: "transfer" }, attrs: { server: "core", sensitivity: "high" } },
      ]),
    );
    expect(decision.decision).toBe("deny");
    expect(codes(decision)).toEqual([["request_error", undefined]]);
  });

  it("denies when a tool-call entity rides along in an admission store", () => {
    const decision = engine.authorize(
      REQUEST,
      bundle([
        application(),
        PLATFORM,
        { uid: { type: "Tool", id: "transfer" }, attrs: { server: "core", sensitivity: "high" } },
      ]),
    );
    expect(codes(decision)).toEqual([["request_error", undefined]]);
  });
});
