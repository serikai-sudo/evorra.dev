import { z } from "zod";

import { compareCodeUnits, contentId, deepFreeze, isSafeText, snapshotPlain } from "./canonical";

/**
 * The canonical registry of the 25 security domains of an agentic deployment. Domains 01-04 are
 * the four layers this package already lowers and checks; 05-25 name the rest of the surface so
 * that coverage can report them honestly instead of silently omitting them.
 *
 * The registry is data, not behaviour: it fixes each domain's id, slug, priority, where its
 * enforcement belongs and how it would be verified, plus the dependencies between domains. Its
 * content address (`REGISTRY_ID`) makes two deployments comparable only when they speak about the
 * very same model: changing one field of one domain changes the address.
 */

export const REGISTRY_VERSION = "registry-v1";

export const DOMAIN_IDS = [
  "01",
  "02",
  "03",
  "04",
  "05",
  "06",
  "07",
  "08",
  "09",
  "10",
  "11",
  "12",
  "13",
  "14",
  "15",
  "16",
  "17",
  "18",
  "19",
  "20",
  "21",
  "22",
  "23",
  "24",
  "25",
] as const;

export type DomainId = (typeof DOMAIN_IDS)[number];

export const DOMAIN_PRIORITIES = ["A", "B", "C"] as const;

export type DomainPriority = (typeof DOMAIN_PRIORITIES)[number];

export type DomainDecl = {
  readonly id: DomainId;
  readonly slug: string;
  readonly title: string;
  readonly priority: DomainPriority;
  /** Where the enforcement of this domain belongs: packages, not prose. */
  readonly enforcementTarget: string;
  /** How the domain would be verified. Only 01-04 are formally checkable in v1. */
  readonly verificationMethod: string;
  /** Domains this one leans on; the graph is acyclic. */
  readonly dependencies: readonly DomainId[];
};

export const DOMAIN_REGISTRY: readonly DomainDecl[] = deepFreeze<readonly DomainDecl[]>([
  {
    id: "01",
    slug: "authorization-cedar",
    title: "Authorization (Cedar)",
    priority: "A",
    enforcementTarget: "policy-engine/cedarLowering",
    verificationMethod: "cross-layer+gate",
    dependencies: [],
  },
  {
    id: "02",
    slug: "database",
    title: "Database",
    priority: "A",
    enforcementTarget: "databaseLowering",
    verificationMethod: "cross-layer+emulator",
    dependencies: [],
  },
  {
    id: "03",
    slug: "network",
    title: "Network",
    priority: "A",
    enforcementTarget: "networkLowering/egress-guard",
    verificationMethod: "oracle+gate",
    dependencies: [],
  },
  {
    id: "04",
    slug: "data-flow",
    title: "Data flow",
    priority: "A",
    enforcementTarget: "dataFlowLowering",
    verificationMethod: "oracle+gate",
    dependencies: [],
  },
  {
    id: "05",
    slug: "identity-delegation",
    title: "Identity and delegation",
    priority: "A",
    enforcementTarget: "identity+pep",
    verificationMethod: "token issuer/aud/ttl",
    dependencies: [],
  },
  {
    id: "06",
    slug: "tool-mcp-integrity",
    title: "Tool and MCP integrity",
    priority: "A",
    enforcementTarget: "server-factory+pep+drift-guard",
    verificationMethod: "signed manifest/version",
    dependencies: ["05"],
  },
  {
    id: "07",
    slug: "runtime-isolation",
    title: "Runtime isolation",
    priority: "A",
    enforcementTarget: "runtime-manager",
    verificationMethod: "isolation tests",
    dependencies: [],
  },
  {
    id: "08",
    slug: "execution-transaction-safety",
    title: "Execution and transaction safety",
    priority: "B",
    enforcementTarget: "transaction-engine+connectors",
    verificationMethod: "dry-run/idempotency",
    dependencies: ["02"],
  },
  {
    id: "09",
    slug: "context-memory-security",
    title: "Context and memory security",
    priority: "B",
    enforcementTarget: "context-guard+memory-store",
    verificationMethod: "provenance/isolation",
    dependencies: [],
  },
  {
    id: "10",
    slug: "workflow-temporal-security",
    title: "Workflow and temporal security",
    priority: "B",
    enforcementTarget: "workflow-engine+pep",
    verificationMethod: "FSM+proof-reachability",
    dependencies: ["01"],
  },
  {
    id: "11",
    slug: "cryptography-secrets",
    title: "Cryptography and secrets",
    priority: "A",
    enforcementTarget: "secrets-manager",
    verificationMethod: "vault/rotation",
    dependencies: [],
  },
  {
    id: "12",
    slug: "software-model-supply-chain",
    title: "Software and model supply chain",
    priority: "A",
    enforcementTarget: "supply-chain-guard+CI",
    verificationMethod: "SBOM/SLSA/provenance",
    dependencies: [],
  },
  {
    id: "13",
    slug: "multi-agent-trust",
    title: "Multi-agent trust",
    priority: "C",
    enforcementTarget: "agent-trust-graph+identity+data-flow",
    verificationMethod: "delegation-chain",
    dependencies: ["05", "04"],
  },
  {
    id: "14",
    slug: "privacy-inference",
    title: "Privacy and inference",
    priority: "C",
    enforcementTarget: "privacy-engine",
    verificationMethod: "query-budget/DP",
    dependencies: ["04"],
  },
  {
    id: "15",
    slug: "resource-resilience",
    title: "Resource resilience",
    priority: "A",
    enforcementTarget: "pep+runtime-manager",
    verificationMethod: "quotas/deadlines",
    dependencies: [],
  },
  {
    id: "16",
    slug: "human-oversight-approval",
    title: "Human oversight and approval",
    priority: "B",
    enforcementTarget: "approval-engine",
    verificationMethod: "signed-one-time-approval",
    dependencies: ["05"],
  },
  {
    id: "17",
    slug: "goal-prompt-trust",
    title: "Goal and prompt trust",
    priority: "B",
    enforcementTarget: "context-guard+policy-compiler",
    verificationMethod: "typed-provenance",
    dependencies: [],
  },
  {
    id: "18",
    slug: "output-interface-validation",
    title: "Output and interface validation",
    priority: "A",
    enforcementTarget: "output-guard+connectors",
    verificationMethod: "output-schema/escaping",
    dependencies: [],
  },
  {
    id: "19",
    slug: "tenant-session-boundary",
    title: "Tenant and session boundary",
    priority: "A",
    enforcementTarget: "tenant-guard",
    verificationMethod: "scoped-queries/keys",
    dependencies: ["05"],
  },
  {
    id: "20",
    slug: "control-plane-policy-integrity",
    title: "Control-plane policy integrity",
    priority: "A",
    enforcementTarget: "control-plane",
    verificationMethod: "MFA/RBAC/signed-versions",
    dependencies: [],
  },
  {
    id: "21",
    slug: "runtime-attestation-drift",
    title: "Runtime attestation and drift",
    priority: "C",
    enforcementTarget: "attestation-agent+drift-guard",
    verificationMethod: "measure-vs-passport",
    dependencies: ["12", "22"],
  },
  {
    id: "22",
    slug: "audit-evidence-integrity",
    title: "Audit and evidence integrity",
    priority: "A",
    enforcementTarget: "audit+evidence",
    verificationMethod: "hash-chain+checkpoints",
    dependencies: [],
  },
  {
    id: "23",
    slug: "detection-containment-recovery",
    title: "Detection, containment and recovery",
    priority: "B",
    enforcementTarget: "monitoring+incident-controller",
    verificationMethod: "kill-switch/rollback",
    dependencies: ["22"],
  },
  {
    id: "24",
    slug: "data-lifecycle-retention",
    title: "Data lifecycle and retention",
    priority: "B",
    enforcementTarget: "lifecycle-manager",
    verificationMethod: "ttl/deletion/legal-hold",
    dependencies: ["04"],
  },
  {
    id: "25",
    slug: "model-routing-governance",
    title: "Model routing governance",
    priority: "C",
    enforcementTarget: "model-router+data-flow+network",
    verificationMethod: "deny-by-default-class",
    dependencies: ["04", "03"],
  },
]);

/**
 * Private on purpose: `deepFreeze` cannot freeze the contents of a Map or a Set, so an exported
 * one would let a consumer rewrite the model the honest-status rule reads. Reach them through the
 * functions below.
 */
const BY_ID: ReadonlyMap<DomainId, DomainDecl> = new Map(
  DOMAIN_REGISTRY.map((domain) => [domain.id, domain]),
);

export function domainById(id: string): DomainDecl | undefined {
  return isDomainId(id) ? BY_ID.get(id) : undefined;
}

export function isDomainId(value: string): value is DomainId {
  return DOMAIN_IDS.some((id) => id === value);
}

/**
 * Domains whose verification method this package can discharge formally in v1: the four layers it
 * lowers and checks. The single source of truth for the honest-status rule — nothing outside this
 * set may be reported or claimed as `proven`.
 */
export const FORMALLY_VERIFIABLE_IDS: readonly DomainId[] = deepFreeze<readonly DomainId[]>([
  "01",
  "02",
  "03",
  "04",
]);

const FORMALLY_VERIFIABLE: ReadonlySet<DomainId> = new Set(FORMALLY_VERIFIABLE_IDS);

export function isFormallyVerifiable(id: string): boolean {
  return isDomainId(id) && FORMALLY_VERIFIABLE.has(id);
}

// --- Content address ----------------------------------------------------------------------------

/** What a registry id names: every field of every domain, in a fixed order. */
export type RegistryDescriptor = {
  readonly version: typeof REGISTRY_VERSION;
  readonly domains: readonly DomainDecl[];
};

const domainText = z
  .string()
  .min(1)
  .max(128)
  .refine((value) => isSafeText(value, false));

const domainId = z.enum(DOMAIN_IDS);

const domainSchema = z.strictObject({
  id: domainId,
  slug: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-z][a-z0-9-]*$/),
  title: domainText,
  priority: z.enum(DOMAIN_PRIORITIES),
  enforcementTarget: domainText,
  verificationMethod: domainText,
  dependencies: z.array(domainId).max(DOMAIN_IDS.length),
}) satisfies z.ZodType<DomainDecl>;

const registrySchema = z.array(domainSchema).min(1).max(DOMAIN_IDS.length);

const descriptorSchema = z.strictObject({
  version: z.literal(REGISTRY_VERSION),
  domains: registrySchema,
}) satisfies z.ZodType<RegistryDescriptor>;

/**
 * Normalizes a registry into the content its address names: field by field (so a stray field is
 * dropped and key order is fixed), dependencies sorted and de-duplicated, domains sorted by id.
 */
export function describeRegistry(registry: readonly DomainDecl[]): RegistryDescriptor {
  return {
    version: REGISTRY_VERSION,
    domains: [...registry]
      .map((domain): DomainDecl => ({
        id: domain.id,
        slug: domain.slug,
        title: domain.title,
        priority: domain.priority,
        enforcementTarget: domain.enforcementTarget,
        verificationMethod: domain.verificationMethod,
        dependencies: [...new Set(domain.dependencies)].sort(compareCodeUnits),
      }))
      .sort((left, right) => compareCodeUnits(left.id, right.id)),
  };
}

/**
 * `registry-` + 128 bits of SHA-256 over the canonical JSON of the descriptor. The same mechanism
 * as the benchmark id of security-gate, on this package's own canonicalizer: a dependency on
 * audit's RFC 8785 canonicalizer would be a new package edge. Returns `undefined` for input that
 * is not plain data of the expected shape; never throws.
 */
export function tryRegistryIdOf(descriptor: unknown): string | undefined {
  try {
    const snapshot = snapshotPlain(descriptor);
    if (!snapshot.ok) {
      return undefined;
    }
    const parsed = descriptorSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return undefined;
    }
    return contentId("registry", describeRegistry(parsed.data.domains));
  } catch {
    return undefined;
  }
}

export const REGISTRY_ID: string = contentId("registry", describeRegistry(DOMAIN_REGISTRY));

/**
 * A registry is the one an id names only if it hashes to that id. Without this, a hand-built
 * registry could carry `REGISTRY_ID` over renamed priorities and claim comparability.
 */
export function isConsistentRegistry(registry: unknown, id: unknown): boolean {
  try {
    const snapshot = snapshotPlain(registry);
    if (!snapshot.ok) {
      return false;
    }
    const parsed = registrySchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return false;
    }
    return typeof id === "string" && tryRegistryIdOf(describeRegistry(parsed.data)) === id;
  } catch {
    return false;
  }
}

// --- Graph --------------------------------------------------------------------------------------

/**
 * Kahn's algorithm over a dependency map: the ids in an order where every dependency precedes its
 * dependent, or `undefined` when the graph has a cycle (a self-dependency is one). Edges pointing
 * outside the map are ignored here — the caller checks that they resolve.
 */
export function acyclicOrder(
  dependencies: ReadonlyMap<string, readonly string[]>,
): readonly string[] | undefined {
  const pending = new Map<string, Set<string>>();
  for (const [id, deps] of dependencies) {
    pending.set(id, new Set([...deps].filter((dep) => dependencies.has(dep))));
  }
  const order: string[] = [];
  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const [id, deps] of [...pending].sort((left, right) =>
      compareCodeUnits(left[0], right[0]),
    )) {
      if (deps.size === 0) {
        order.push(id);
        pending.delete(id);
        pending.forEach((rest) => rest.delete(id));
        progressed = true;
      }
    }
  }
  return pending.size === 0 ? order : undefined;
}
