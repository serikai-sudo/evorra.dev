import { verifyAuditChain, type VerifyReport } from "@mcpshield/audit";
import {
  auditEvents,
  createDatabase,
  policyVersions,
  slugSchema,
  type Database,
} from "@mcpshield/db";
import { desc, eq, sql } from "drizzle-orm";

import { readDatabaseConfig, type OptionalConfig } from "@/env";

import {
  AUDIT_HEAD_FIXTURE,
  EVIDENCE_PACKS,
  SERVERS,
  VOCABULARY,
  type AuditHead,
  type EvidencePack,
  type ServerDetail,
  type Vocabulary,
} from "./fixtures";
import { formatCount } from "./format";
import {
  toPolicyDetail,
  toPolicySummary,
  type PolicyDetail,
  type PolicySummary,
  type PolicyVersionDetailRow,
  type PolicyVersionRow,
} from "./policies";

/**
 * Data loaders for Server Components. Every result says where it came from:
 * - `fixture`: the backend for it is not configured (explicit demo mode) or not built yet;
 * - `live`: read from the configured backend;
 * - `unavailable`: the backend IS configured but failed or timed out. Never a fixture fallback:
 *   demo data must not pass for live data.
 */
export type FromFixture<T> = { readonly source: "fixture"; readonly data: T };

export type Sourced<T> =
  | FromFixture<T>
  | { readonly source: "live"; readonly data: T }
  | { readonly source: "unavailable" };

/** Live head of the audit chain, or `null` when the chain is empty. */
export type LiveAuditHead = AuditHead | null;

export type AuditVerification =
  /** No audit database configured: there is nothing real to verify. */
  | { readonly status: "demo" }
  | { readonly status: "unavailable" }
  /** The chain has no entries: nothing was verified, so nothing is claimed. */
  | { readonly status: "empty" }
  | { readonly status: "verified"; readonly entries: string }
  /** `entry`: the first entry that does not check out, when the report names one. */
  | { readonly status: "tampered"; readonly entry?: string };

/** State of the "Verify the log now" form: `idle` until the first check. */
export type AuditVerifyState = { readonly status: "idle" } | AuditVerification;

const HEAD_STATEMENT_TIMEOUT_MS = 2_000;
const HEAD_DEADLINE_MS = 2_500;
const POLICIES_STATEMENT_TIMEOUT_MS = 2_000;
const POLICIES_DEADLINE_MS = 2_500;
/** The newest versions the list shows; the register grows without bound. */
const POLICIES_LIMIT = 100;
const VERIFY_TIMEOUT_MS = 30_000;
const VERIFY_DEADLINE_MS = 35_000;

/** A page shows the "Demo data" notice when one of its loaders answered from fixtures. */
export function showsDemoData(
  ...results: readonly { readonly source: "fixture" | "live" | "unavailable" }[]
): boolean {
  return results.some((result) => result.source === "fixture");
}

/** Route parameter → id, or `undefined` (the page answers 404). */
export function parseId(value: unknown): string | undefined {
  const parsed = slugSchema.safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

function fingerprint(hash: Uint8Array): string {
  const hex = Buffer.from(hash).toString("hex");
  return `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

/** Rejects after `ms`; the late result of `work` is ignored. */
function withDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error("deadline"));
    }, ms);
  });
  return Promise.race([work, deadline]).finally(() => {
    clearTimeout(timer);
  });
}

/** The two audit reads the control plane needs; the Postgres one is `postgresAuditStore`. */
export type AuditStore = {
  /** Latest entry of the chain as stored (not verified), or `null` for an empty chain. */
  readonly head: () => Promise<LiveAuditHead>;
  /** Full verification of the chain, not trusting the database. */
  readonly verify: () => Promise<VerifyReport>;
};

async function readHead(db: Database): Promise<LiveAuditHead> {
  const rows = await db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(HEAD_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({ sequenceNumber: auditEvents.sequenceNumber, hash: auditEvents.hash })
        .from(auditEvents)
        .orderBy(desc(auditEvents.sequenceNumber))
        .limit(1);
    },
    { accessMode: "read only" },
  );
  const head = rows[0];
  return head === undefined
    ? null
    : { entries: head.sequenceNumber, fingerprint: fingerprint(head.hash) };
}

/**
 * The newest versions of the signed policy register.
 *
 * Read only and bounded, like every read this file makes from a page: a screen must not be able
 * to hold a write lock or to run without a deadline. Ordered by version number, which the writer
 * assigns as "last plus one", so the newest change is first.
 */
async function readPolicyVersions(db: Database): Promise<readonly PolicyVersionRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          versionNumber: policyVersions.versionNumber,
          requirementText: policyVersions.requirementText,
          irHash: policyVersions.irHash,
          bundleDigest: policyVersions.bundleDigest,
          authorSub: policyVersions.authorSub,
          approverSub: policyVersions.approverSub,
          approvedAt: policyVersions.approvedAt,
          createdAt: policyVersions.createdAt,
        })
        .from(policyVersions)
        .orderBy(desc(policyVersions.versionNumber))
        .limit(POLICIES_LIMIT);
    },
    { accessMode: "read only" },
  );
}

/**
 * One version of the register, in full.
 *
 * A separate query rather than a filter over the list: the list is capped at the newest hundred
 * versions, so an older version would be missing from it while being perfectly real, and the
 * detail screen would answer 404 for a row that exists.
 */
async function readPolicyVersion(
  db: Database,
  versionNumber: number,
): Promise<PolicyVersionDetailRow | undefined> {
  const rows = await db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          versionNumber: policyVersions.versionNumber,
          requirementText: policyVersions.requirementText,
          irHash: policyVersions.irHash,
          bundleDigest: policyVersions.bundleDigest,
          authorSub: policyVersions.authorSub,
          approverSub: policyVersions.approverSub,
          approvedAt: policyVersions.approvedAt,
          createdAt: policyVersions.createdAt,
          signatureKeyId: policyVersions.signatureKeyId,
          signatureValue: policyVersions.signatureValue,
        })
        .from(policyVersions)
        .where(eq(policyVersions.versionNumber, BigInt(versionNumber)))
        .limit(1);
    },
    { accessMode: "read only" },
  );
  return rows[0];
}

/**
 * One pool per URL for the whole process. The audit card reads through it, and so does the live
 * MCP server's audit sink and checkpoint writer (`./mcp-server`): a second pool would double the
 * connections to the same database and, worse, serialise the hash chain against itself across two
 * sets of connections for no reason.
 */
const pools = new Map<string, Database>();

export function sharedDatabase(databaseUrl: string): Database {
  const existing = pools.get(databaseUrl);
  if (existing !== undefined) {
    return existing;
  }
  const { db } = createDatabase(databaseUrl);
  pools.set(databaseUrl, db);
  return db;
}

/** Audit reads over a pooled connection to `DATABASE_URL`; the pool lives for the process. */
export function postgresAuditStore(databaseUrl: string): AuditStore {
  const db = sharedDatabase(databaseUrl);
  return {
    head: () => readHead(db),
    verify: () => verifyAuditChain({ db, timeoutMs: VERIFY_TIMEOUT_MS }),
  };
}

export type BackendDeps = {
  readonly database: OptionalConfig<string>;
  readonly openAuditStore?: (databaseUrl: string) => AuditStore;
  readonly readPolicies?: (databaseUrl: string) => Promise<readonly PolicyVersionRow[]>;
  readonly readPolicy?: (
    databaseUrl: string,
    versionNumber: number,
  ) => Promise<PolicyVersionDetailRow | undefined>;
};

/** Which policy the live server is enforcing, when the composition is already running. */
export type DeployedPolicy = { readonly irHash: string; readonly serverLabel: string };

/**
 * Loaders typed `FromFixture` have no backend in the product yet (`pep`, `evidence`); when one
 * arrives the type widens to `Sourced` and every page must handle it.
 */
export type Backend = {
  /**
   * The signed policy register. `deployed` is passed in rather than read here: the only way to
   * know which policy is live is to ask the composition, and this module must not import it, both
   * because that would be a cycle through `sharedDatabase` and because reading a list must never
   * be the thing that starts a worker.
   */
  policies(deployed?: DeployedPolicy): Promise<Sourced<readonly PolicySummary[]>>;
  /**
   * One version. `live` with `undefined` data means the register answered and has no such
   * version, which the page turns into a 404; `unavailable` means it did not answer, which is a
   * different thing and must not read as "no such policy".
   */
  policy(
    versionNumber: number,
    deployed?: DeployedPolicy,
  ): Promise<Sourced<PolicyDetail | undefined>>;
  vocabulary(): FromFixture<Vocabulary>;
  /** `undefined` for an invalid or unknown id. */
  server(id: unknown): FromFixture<ServerDetail> | undefined;
  evidence(id: unknown): FromFixture<EvidencePack> | undefined;
  auditHead(): Promise<Sourced<LiveAuditHead>>;
  verifyAudit(): Promise<AuditVerification>;
};

export function createBackend(deps: BackendDeps): Backend {
  let store: AuditStore | undefined;
  /** At most one full-chain verification at a time: concurrent requests share its result. */
  let verifying: Promise<AuditVerification> | undefined;
  /** Opened lazily, once; only reached when the configuration is `present`. */
  const auditStore = (databaseUrl: string): AuditStore => {
    store ??= (deps.openAuditStore ?? postgresAuditStore)(databaseUrl);
    return store;
  };

  const verify = async (): Promise<AuditVerification> => {
    switch (deps.database.kind) {
      case "absent":
        return { status: "demo" };
      case "invalid":
        return { status: "unavailable" };
      case "present":
        try {
          const report = await withDeadline(
            auditStore(deps.database.value).verify(),
            VERIFY_DEADLINE_MS,
          );
          if (!report.valid) {
            const at = report.firstBreakAt?.sequenceNumber;
            return at === undefined
              ? { status: "tampered" }
              : { status: "tampered", entry: formatCount(at) };
          }
          return report.head === undefined
            ? { status: "empty" }
            : { status: "verified", entries: formatCount(report.head.sequenceNumber) };
        } catch {
          return { status: "unavailable" };
        }
    }
  };

  return {
    policies: async (deployed) => {
      // No fixture branch at all. The register exists, so an answer that is not from it would be
      // invented data on a screen whose whole subject is what the bank actually approved.
      if (deps.database.kind !== "present") {
        return { source: "unavailable" };
      }
      try {
        const read =
          deps.readPolicies ?? ((url: string) => readPolicyVersions(sharedDatabase(url)));
        const rows = await withDeadline(read(deps.database.value), POLICIES_DEADLINE_MS);
        return { source: "live", data: rows.map((row) => toPolicySummary(row, deployed)) };
      } catch {
        return { source: "unavailable" };
      }
    },
    policy: async (versionNumber, deployed) => {
      if (deps.database.kind !== "present") {
        return { source: "unavailable" };
      }
      try {
        const read =
          deps.readPolicy ??
          ((url: string, version: number) => readPolicyVersion(sharedDatabase(url), version));
        const row = await withDeadline(
          read(deps.database.value, versionNumber),
          POLICIES_DEADLINE_MS,
        );
        return {
          source: "live",
          data: row === undefined ? undefined : toPolicyDetail(row, deployed),
        };
      } catch {
        return { source: "unavailable" };
      }
    },
    vocabulary: () => ({ source: "fixture", data: VOCABULARY }),
    server: (value) => {
      const id = parseId(value);
      const server = SERVERS.find((entry) => entry.id === id);
      return server === undefined ? undefined : { source: "fixture", data: server };
    },
    evidence: (value) => {
      const id = parseId(value);
      const pack = EVIDENCE_PACKS.find((entry) => entry.id === id);
      return pack === undefined ? undefined : { source: "fixture", data: pack };
    },
    auditHead: async () => {
      switch (deps.database.kind) {
        case "absent":
          return { source: "fixture", data: AUDIT_HEAD_FIXTURE };
        case "invalid":
          return { source: "unavailable" };
        case "present":
          try {
            const head = auditStore(deps.database.value).head();
            return { source: "live", data: await withDeadline(head, HEAD_DEADLINE_MS) };
          } catch {
            return { source: "unavailable" };
          }
      }
    },
    verifyAudit: () => {
      verifying ??= verify().finally(() => {
        verifying = undefined;
      });
      return verifying;
    },
  };
}

let processBackend: Backend | undefined;

/** The process-wide backend, configured from the environment on first use. */
export function getBackend(): Backend {
  processBackend ??= createBackend({ database: readDatabaseConfig(process.env) });
  return processBackend;
}
