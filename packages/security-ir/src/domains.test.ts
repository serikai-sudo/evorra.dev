import { describe, expect, it } from "vitest";

import { canonicalJson } from "./canonical";
import {
  acyclicOrder,
  domainById,
  DOMAIN_IDS,
  DOMAIN_PRIORITIES,
  DOMAIN_REGISTRY,
  type DomainDecl,
  type DomainId,
  describeRegistry,
  FORMALLY_VERIFIABLE_IDS,
  isFormallyVerifiable,
  isConsistentRegistry,
  REGISTRY_ID,
  tryRegistryIdOf,
} from "./domains";

function idsWith(priority: string): readonly DomainId[] {
  return DOMAIN_REGISTRY.filter((domain) => domain.priority === priority).map(
    (domain) => domain.id,
  );
}

describe("DOMAIN_REGISTRY: the model is complete and well formed", () => {
  it("names the 25 domains once each, in order", () => {
    expect(DOMAIN_REGISTRY).toHaveLength(25);
    expect(DOMAIN_REGISTRY.map((domain) => domain.id)).toEqual([...DOMAIN_IDS]);
    expect(new Set(DOMAIN_REGISTRY.map((domain) => domain.slug)).size).toBe(25);
    expect(DOMAIN_REGISTRY.every((domain) => domainById(domain.id) === domain)).toBe(true);
    expect(domainById("26")).toBeUndefined();
    for (const domain of DOMAIN_REGISTRY) {
      expect(domain.slug).toMatch(/^[a-z][a-z0-9-]*$/);
      expect(domain.title.length).toBeGreaterThan(0);
      expect(domain.enforcementTarget.length).toBeGreaterThan(0);
      expect(domain.verificationMethod.length).toBeGreaterThan(0);
    }
    expect([...FORMALLY_VERIFIABLE_IDS]).toEqual(["01", "02", "03", "04"]);
    expect(Object.isFrozen(FORMALLY_VERIFIABLE_IDS)).toBe(true);
    for (const domain of DOMAIN_REGISTRY) {
      expect(isFormallyVerifiable(domain.id), domain.id).toBe(
        FORMALLY_VERIFIABLE_IDS.includes(domain.id),
      );
    }
    expect(isFormallyVerifiable("26")).toBe(false);
  });

  it("has priorities A, B and C over the declared split", () => {
    for (const domain of DOMAIN_REGISTRY) {
      expect(DOMAIN_PRIORITIES).toContain(domain.priority);
    }
    expect(idsWith("A")).toEqual([
      "01",
      "02",
      "03",
      "04",
      "05",
      "06",
      "07",
      "11",
      "12",
      "15",
      "18",
      "19",
      "20",
      "22",
    ]);
    expect(idsWith("B")).toEqual(["08", "09", "10", "16", "17", "23", "24"]);
    expect(idsWith("C")).toEqual(["13", "14", "21", "25"]);
    expect(idsWith("A").length + idsWith("B").length + idsWith("C").length).toBe(25);
  });

  it("depends only on declared domains, and the graph is acyclic", () => {
    for (const domain of DOMAIN_REGISTRY) {
      for (const dependency of domain.dependencies) {
        expect(domainById(dependency)).toBeDefined();
        expect(dependency).not.toBe(domain.id);
      }
    }
    const graph = new Map(DOMAIN_REGISTRY.map((domain) => [domain.id, domain.dependencies]));
    const order = acyclicOrder(graph);
    expect(order).toHaveLength(25);
    for (const domain of DOMAIN_REGISTRY) {
      for (const dependency of domain.dependencies) {
        expect(order?.indexOf(dependency)).toBeLessThan(order?.indexOf(domain.id) ?? -1);
      }
    }
    // A cycle, and a self-dependency, are both refused.
    expect(
      acyclicOrder(
        new Map([
          ["01", ["02"]],
          ["02", ["01"]],
        ]),
      ),
    ).toBeUndefined();
    expect(acyclicOrder(new Map([["01", ["01"]]]))).toBeUndefined();
    // Edges pointing outside the map are the caller's business, not a cycle.
    expect(acyclicOrder(new Map([["06", ["05"]]]))).toEqual(["06"]);
  });
});

describe("REGISTRY_ID: the address names the content", () => {
  it("is the content address of the registry and is pinned", () => {
    // Pinned on purpose: an edit to the 25-domain model has to break this test and be stated.
    expect(REGISTRY_ID).toBe("registry-cb9752611f4f9946c254622e5b899280");
    expect(REGISTRY_ID).toMatch(/^registry-[0-9a-f]{32}$/);
    expect(tryRegistryIdOf(describeRegistry(DOMAIN_REGISTRY))).toBe(REGISTRY_ID);
    // The descriptor survives a file round-trip: the address is a function of content only.
    expect(tryRegistryIdOf(JSON.parse(JSON.stringify(describeRegistry(DOMAIN_REGISTRY))))).toBe(
      REGISTRY_ID,
    );
  });

  it("changes when a field changes, and not when a dependency list is permuted", () => {
    const mutations: readonly Partial<DomainDecl>[] = [
      { priority: "C" },
      { slug: "authorization" },
      { title: "Authorisation" },
      { enforcementTarget: "policy-engine" },
      { verificationMethod: "gate" },
      { dependencies: ["02"] },
    ];
    for (const mutation of mutations) {
      const mutated = DOMAIN_REGISTRY.map((domain) =>
        domain.id === "01" ? { ...domain, ...mutation } : domain,
      );
      expect(tryRegistryIdOf(describeRegistry(mutated)), canonicalJson(mutation)).not.toBe(
        REGISTRY_ID,
      );
    }
    // A dropped domain is a different model too.
    expect(tryRegistryIdOf(describeRegistry(DOMAIN_REGISTRY.slice(1)))).not.toBe(REGISTRY_ID);
    // Order inside a dependency list, and duplicates in it, are normalized away.
    const permuted = DOMAIN_REGISTRY.map((domain) =>
      domain.id === "25" ? { ...domain, dependencies: ["03", "04", "03"] as DomainId[] } : domain,
    );
    expect(tryRegistryIdOf(describeRegistry(permuted))).toBe(REGISTRY_ID);
  });

  it("refuses a registry that carries an address it does not hash to", () => {
    expect(isConsistentRegistry(DOMAIN_REGISTRY, REGISTRY_ID)).toBe(true);
    const relabelled = DOMAIN_REGISTRY.map((domain) =>
      domain.priority === "A" ? { ...domain, priority: "C" as const } : domain,
    );
    expect(isConsistentRegistry(relabelled, REGISTRY_ID)).toBe(false);
    expect(isConsistentRegistry(DOMAIN_REGISTRY, "registry-0000")).toBe(false);
    expect(isConsistentRegistry(DOMAIN_REGISTRY, undefined)).toBe(false);
    // Input that is not plain data of the expected shape is refused, never thrown on.
    expect(isConsistentRegistry([{ id: "01" }], REGISTRY_ID)).toBe(false);
    expect(isConsistentRegistry("registry", REGISTRY_ID)).toBe(false);
    expect(
      isConsistentRegistry(
        new Proxy([] as unknown[], {
          ownKeys: () => {
            throw new Error("hostile");
          },
        }),
        REGISTRY_ID,
      ),
    ).toBe(false);
    expect(tryRegistryIdOf({ version: "registry-v2", domains: [] })).toBeUndefined();
    expect(tryRegistryIdOf(undefined)).toBeUndefined();
  });
});
