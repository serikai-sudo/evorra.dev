import { describe, expect, it } from "vitest";

import { type DomainRequirements, profileStatusOf, validateProfile } from "./domain-contract";
import { domainById, DOMAIN_REGISTRY } from "./domains";

const IR_ID = `ir-${"0".repeat(32)}`;

type Entry = Record<string, unknown>;
type Overrides = Readonly<Record<string, Entry>>;
type Profile = { version: unknown; irId: unknown; domains: readonly Entry[] };

function requirement(over: Entry = {}): Entry {
  return { id: "r-1", status: "specified", mandatory: false, traceId: "trace", ...over };
}

function entryOf(domainId: string, over: Entry = {}): Entry {
  const declared = domainById(domainId === "26" ? "01" : domainId);
  return {
    domainId,
    schemaVersion: "v1",
    applicability: "applicable",
    enforcementTarget: declared?.enforcementTarget,
    verificationMethod: declared?.verificationMethod,
    requirements: [requirement({ id: `${declared?.slug ?? "x"}-1`, traceId: `trace-${domainId}` })],
    evidenceRefs: [],
    failureMode: "fail_closed",
    dependencies: [...(declared?.dependencies ?? [])],
    ...over,
  };
}

/** A profile covering every declared domain (or only those named), one requirement each. */
function profileOf(overrides: Overrides = {}, only?: readonly string[]): Profile {
  return {
    version: "profile-v1",
    irId: IR_ID,
    domains: DOMAIN_REGISTRY.filter((domain) => only === undefined || only.includes(domain.id)).map(
      (domain) => entryOf(domain.id, overrides[domain.id] ?? {}),
    ),
  };
}

function codeOf(input: unknown): string {
  const result = validateProfile(input);
  return result.ok ? "ok" : `${result.code} ${result.path}`;
}

describe("validateProfile: the contract of every domain", () => {
  it("accepts a profile that covers all 25 domains, and a coherent partial one", () => {
    const result = validateProfile(profileOf());
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error(result.path);
    }
    expect(result.profile.version).toBe("profile-v1");
    expect(result.profile.irId).toBe(IR_ID);
    expect(result.profile.domains).toHaveLength(25);
    expect(result.profile.domains.map((domain) => domain.domainId)).toEqual(
      DOMAIN_REGISTRY.map((domain) => domain.id),
    );
    expect(codeOf(profileOf({}, ["01", "02"]))).toBe("ok");
    expect(codeOf(profileOf({}, []))).toBe("ok");
    // Frozen: a caller cannot rewrite a validated profile and hand it on.
    expect(Object.isFrozen(result.profile)).toBe(true);
    expect(Object.isFrozen(result.profile.domains)).toBe(true);
    expect(Object.isFrozen(result.profile.domains[0]?.requirements)).toBe(true);
  });

  it("refuses a domain the registry does not declare, and a domain stated twice", () => {
    expect(codeOf({ ...profileOf({}, []), domains: [entryOf("26")] })).toBe(
      "unknown_domain profile.domains.0.domainId",
    );
    expect(codeOf({ ...profileOf({}, []), domains: [entryOf("01"), entryOf("01")] })).toBe(
      "invalid_profile profile.domains.1.domainId",
    );
  });

  it("refuses a dependency that is absent, unknown, or under-declared", () => {
    // 06 leans on 05, and 05 is not covered by this profile.
    expect(codeOf(profileOf({}, ["06"]))).toBe(
      "unresolved_dependency profile.domains.0.dependencies.0",
    );
    expect(codeOf(profileOf({}, ["05", "06"]))).toBe("ok");
    expect(codeOf(profileOf({ "01": { dependencies: ["99"] } }, ["01"]))).toBe(
      "unknown_domain profile.domains.0.dependencies.0",
    );
    // The registry's coupling may not be under-declared.
    expect(codeOf(profileOf({ "06": { dependencies: [] } }, ["05", "06"]))).toBe(
      "unresolved_dependency profile.domains.1.dependencies",
    );
  });

  it("refuses a cycle, including a self-dependency", () => {
    expect(
      codeOf(
        profileOf({ "01": { dependencies: ["02"] }, "02": { dependencies: ["01"] } }, ["01", "02"]),
      ),
    ).toBe("cyclic_dependency profile.domains");
    expect(codeOf(profileOf({ "01": { dependencies: ["01"] } }, ["01"]))).toBe(
      "cyclic_dependency profile.domains",
    );
    // Coupling beyond the registry's is allowed while it stays acyclic.
    expect(codeOf(profileOf({ "02": { dependencies: ["01"] } }, ["01", "02"]))).toBe("ok");
  });

  it("refuses two requirements with one id", () => {
    expect(
      codeOf(
        profileOf(
          { "01": { requirements: [requirement(), requirement({ status: "enforced" })] } },
          ["01"],
        ),
      ),
    ).toBe("invalid_profile profile.domains.0.requirements.1.id");
    expect(
      codeOf(
        profileOf({ "01": { requirements: [requirement(), requirement({ id: "r-2" })] } }, ["01"]),
      ),
    ).toBe("ok");
  });

  it("refuses a PROVEN claim for a domain no formal check can discharge", () => {
    // 16 is human oversight: no mechanism exists, so no proof can exist either.
    expect(
      codeOf(
        profileOf({ "16": { requirements: [requirement({ status: "proven" })] } }, ["05", "16"]),
      ),
    ).toBe("invalid_profile profile.domains.1.requirements.0.status");
    for (const domainId of ["05", "06", "11", "22", "25"]) {
      const scope = ["03", "04", "05", "06", "11", "22", "25"];
      const claim = { requirements: [requirement({ status: "proven" })] };
      expect(
        codeOf(profileOf({ [domainId]: claim }, scope)).startsWith("invalid_profile"),
        domainId,
      ).toBe(true);
    }
    // The four built layers may claim it; coverage then derives the truth regardless.
    for (const domainId of ["01", "02", "03", "04"]) {
      const claim = { requirements: [requirement({ status: "proven" })] };
      expect(codeOf(profileOf({ [domainId]: claim }, ["01", "02", "03", "04"])), domainId).toBe(
        "ok",
      );
    }
  });

  it("reads a domain as strong as its weakest requirement", () => {
    const of = (statuses: readonly string[]): DomainRequirements => {
      const result = validateProfile(
        profileOf(
          {
            "01": {
              requirements: statuses.map((status, index) =>
                requirement({ id: `r-${String(index)}`, status }),
              ),
            },
          },
          ["01"],
        ),
      );
      if (!result.ok) {
        throw new Error(result.path);
      }
      const [domain] = result.profile.domains;
      if (domain === undefined) {
        throw new Error("domain");
      }
      return domain;
    };
    expect(profileStatusOf(of(["proven", "proven"]))).toBe("proven");
    expect(profileStatusOf(of(["proven", "enforced"]))).toBe("enforced");
    expect(profileStatusOf(of(["enforced", "specified"]))).toBe("specified");
    expect(profileStatusOf(of(["proven", "not_enforced", "enforced"]))).toBe("not_enforced");
    expect(profileStatusOf(of([]))).toBe("not_enforced");
  });

  it("refuses a profile that restates where a domain is enforced or how it is verified", () => {
    expect(codeOf(profileOf({ "01": { enforcementTarget: "my-engine" } }, ["01"]))).toBe(
      "invalid_profile profile.domains.0.enforcementTarget",
    );
    expect(codeOf(profileOf({ "01": { verificationMethod: "trust me" } }, ["01"]))).toBe(
      "invalid_profile profile.domains.0.verificationMethod",
    );
    // A domain declared non-applicable cannot carry a mandatory requirement.
    expect(
      codeOf(
        profileOf(
          {
            "01": {
              applicability: "not_applicable",
              requirements: [requirement({ mandatory: true })],
            },
          },
          ["01"],
        ),
      ),
    ).toBe("invalid_profile profile.domains.0.requirements.0.mandatory");
  });

  it("reports paths built from schema field names and indices only", () => {
    expect(codeOf(profileOf({ "01": { "SECRET-KEY": 1 } }, ["01"]))).toBe(
      "invalid_profile profile.domains.0.[key]",
    );
    expect(
      codeOf(profileOf({ "01": { requirements: [requirement({ status: "great" })] } }, ["01"])),
    ).toBe("invalid_profile profile.domains.0.requirements.0.status");
    expect(codeOf(profileOf({ "01": { failureMode: "fail_sometimes" } }, ["01"]))).toBe(
      "invalid_profile profile.domains.0.failureMode",
    );
    expect(codeOf(profileOf({ "01": { evidenceRefs: ["ok", "bad‮text"] } }, ["01"]))).toBe(
      "invalid_profile profile.domains.0.evidenceRefs.1",
    );
    expect(codeOf({ version: "profile-v2", irId: IR_ID, domains: [] })).toBe(
      "invalid_profile profile.version",
    );
    expect(codeOf({ version: "profile-v1", irId: "nope", domains: [] })).toBe(
      "invalid_profile profile.irId",
    );
  });

  it("is fail-closed on input that is not a plain profile, and on a missing field", () => {
    for (const input of [
      undefined,
      null,
      "profile",
      42,
      [],
      {},
      { version: "profile-v1", irId: IR_ID },
      new Proxy(
        {},
        {
          ownKeys: () => {
            throw new Error("hostile");
          },
        },
      ),
    ]) {
      const result = validateProfile(input);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("invalid_profile");
        expect(result.path.startsWith("profile")).toBe(true);
      }
    }
    // A missing flag is a refusal, never a default: fail closed through explicitness.
    const base = entryOf("01");
    const withoutMandatory = {
      ...base,
      requirements: [{ id: "r-1", status: "specified", traceId: "trace" }],
    };
    expect(codeOf({ ...profileOf({}, []), domains: [withoutMandatory] })).toBe(
      "invalid_profile profile.domains.0.requirements.0.mandatory",
    );
    const { failureMode, ...withoutFailureMode } = base;
    expect(failureMode).toBe("fail_closed");
    expect(codeOf({ ...profileOf({}, []), domains: [withoutFailureMode] })).toBe(
      "invalid_profile profile.domains.0.failureMode",
    );
  });
});
