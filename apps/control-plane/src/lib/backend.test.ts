import type { VerifyReport } from "@mcpshield/audit";
import { describe, expect, it } from "vitest";

import { readDatabaseConfig, readModelConfig } from "@/env";

import { createBackend, parseId, type AuditStore } from "./backend";
import type { AuditRow } from "./decisions";
import type { PolicyVersionDetailRow } from "./policies";
import { formatCount } from "./format";
import type { readOperators } from "./operators";

const DATABASE = { kind: "present", value: "postgres://u:p@127.0.0.1:5432/d" } as const;

/** The three honest answers a loader gives when it has no data, each naming why. */
const NOT_CONFIGURED = { source: "unavailable", reason: "not_configured" } as const;
const MISCONFIGURED = { source: "unavailable", reason: "misconfigured" } as const;
const DID_NOT_ANSWER = { source: "unavailable", reason: "did_not_answer" } as const;

/** An audit store whose reads fail or never settle: no database and no network in unit tests. */
function failingStore(behaviour: "throws" | "hangs"): AuditStore {
  const fail = () =>
    behaviour === "throws"
      ? Promise.reject(new Error("connect ECONNREFUSED"))
      : new Promise<never>(() => undefined);
  return { head: fail, verify: fail };
}

function storeWith(report: VerifyReport): AuditStore {
  return {
    head: () => Promise.resolve({ entries: 3n, fingerprint: "00000000…00000003" }),
    verify: () => Promise.resolve(report),
  };
}

describe("environment", () => {
  it("no DATABASE_URL is the demo mode; a malformed one is invalid, never demo", () => {
    expect(readDatabaseConfig({})).toEqual({ kind: "absent" });
    expect(readDatabaseConfig({ DATABASE_URL: "not a url" })).toEqual({ kind: "invalid" });
    expect(readDatabaseConfig({ DATABASE_URL: "https://example.invalid/db" })).toEqual({
      kind: "invalid",
    });
    expect(readDatabaseConfig({ DATABASE_URL: "postgres://u:p@127.0.0.1:5432/d" }).kind).toBe(
      "present",
    );
  });

  it("the model is all or nothing", () => {
    expect(readModelConfig({})).toEqual({ kind: "absent" });
    expect(readModelConfig({ MCPSHIELD_MODEL_NAME: "m" })).toEqual({ kind: "invalid" });
    expect(
      readModelConfig({
        MCPSHIELD_MODEL_BASE_URL: "http://127.0.0.1:8000/v1",
        MCPSHIELD_MODEL_API_KEY: "placeholder",
        MCPSHIELD_MODEL_NAME: "m",
      }).kind,
    ).toBe("present");
  });

  it("does not echo values in its result", () => {
    const result = readDatabaseConfig({ DATABASE_URL: "postgres://user:hunter2@" });
    expect(JSON.stringify(result)).not.toContain("hunter2");
  });
});

describe("loaders", () => {
  const demo = createBackend({ database: { kind: "absent" } });

  it("has exactly one fixture left, and it is one with no backend to read", () => {
    // The vocabulary is built into the application because no registry of tools exists; the screen
    // that shows it says so. Every other loader reads a backend that exists, which is why none of
    // them falls back to a sample.
    expect(demo.vocabulary()).toMatchObject({ source: "fixture" });
    expect(demo.vocabulary().data.actions.length).toBeGreaterThan(0);
  });

  it("never answer the policy list from a fixture", async () => {
    // The register exists, so there is nothing to stand in for it. An unconfigured database is
    // a screen that says so, not a screen showing rules the bank never approved.
    await expect(demo.policies()).resolves.toEqual(NOT_CONFIGURED);
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.policies()).resolves.toEqual(MISCONFIGURED);
  });

  it("never answer one version from a fixture either", async () => {
    await expect(demo.policy(1)).resolves.toEqual(NOT_CONFIGURED);
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.policy(1)).resolves.toEqual(MISCONFIGURED);
  });

  it("never answer the decisions or the audit head from a fixture", async () => {
    // The chain exists, and a fingerprint nobody computed, shown where an operator checks whether
    // the log was tampered with, is the worst possible place for demo data.
    await expect(demo.decisions()).resolves.toEqual(NOT_CONFIGURED);
    await expect(demo.auditHead()).resolves.toEqual(NOT_CONFIGURED);
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.decisions()).resolves.toEqual(MISCONFIGURED);
    await expect(broken.auditHead()).resolves.toEqual(MISCONFIGURED);
  });

  it("parses route ids strictly", () => {
    expect(parseId("credit-dossier")).toBe("credit-dossier");
    for (const id of ["Credit-Dossier", "credit dossier", "../credit-dossier", "", 42, undefined]) {
      expect(parseId(id), JSON.stringify(id)).toBeUndefined();
    }
  });
});

describe("audit head", () => {
  it("is unavailable with no database, and never a fingerprint nobody computed", async () => {
    const backend = createBackend({ database: { kind: "absent" } });
    expect(await backend.auditHead()).toEqual(NOT_CONFIGURED);
    // `verifyAudit` still answers `demo` here: it is the one place where saying "there is nothing
    // real to verify" is the whole message, and the screen renders it as unavailable.
    expect(await backend.verifyAudit()).toEqual({ status: "demo" });
  });

  it("is unavailable, not the fixture, when the configuration is invalid", async () => {
    const backend = createBackend({ database: { kind: "invalid" } });
    expect(await backend.auditHead()).toEqual(MISCONFIGURED);
    expect(await backend.verifyAudit()).toEqual({ status: "unavailable" });
  });

  it("is unavailable, not the fixture, when the configured database fails", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => failingStore("throws"),
    });
    expect(await backend.auditHead()).toEqual(DID_NOT_ANSWER);
    expect(await backend.verifyAudit()).toEqual({ status: "unavailable" });
  });

  it("gives up on a hanging database after its deadline", { timeout: 10_000 }, async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => failingStore("hangs"),
    });
    const started = performance.now();
    expect(await backend.auditHead()).toEqual(DID_NOT_ANSWER);
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it("opens the store once per backend, with the configured URL", async () => {
    const urls: string[] = [];
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: (url) => {
        urls.push(url);
        return failingStore("throws");
      },
    });
    await backend.auditHead();
    await backend.verifyAudit();
    expect(urls).toEqual([DATABASE.value]);
  });

  it("reports the live head and a verified chain", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () =>
        storeWith({
          valid: true,
          anchored: false,
          checked: 3,
          head: { sequenceNumber: 14_392n, hash: "ab" },
        }),
    });
    expect(await backend.auditHead()).toEqual({
      source: "live",
      data: { entries: 3n, fingerprint: "00000000…00000003" },
    });
    expect(await backend.verifyAudit()).toEqual({ status: "verified", entries: "14,392" });
  });

  it("reports where the chain breaks", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () =>
        storeWith({
          valid: false,
          anchored: false,
          checked: 41,
          firstBreakAt: { sequenceNumber: 1_042n, reason: "wrong_hash" },
        }),
    });
    expect(await backend.verifyAudit()).toEqual({ status: "tampered", entry: "1,042" });
  });
});

describe("audit verification edge cases", () => {
  it("an empty chain is not reported as verified", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => storeWith({ valid: true, anchored: false, checked: 0 }),
    });
    expect(await backend.verifyAudit()).toEqual({ status: "empty" });
  });

  it("a break without a location is tampered, without an invented entry number", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => storeWith({ valid: false, anchored: false, checked: 0 }),
    });
    expect(await backend.verifyAudit()).toEqual({ status: "tampered" });
  });

  it("concurrent requests share one full-chain verification", async () => {
    let scans = 0;
    let finish: (report: VerifyReport) => void = () => undefined;
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => ({
        head: () => Promise.resolve(null),
        verify: () => {
          scans += 1;
          return new Promise<VerifyReport>((resolve) => {
            finish = resolve;
          });
        },
      }),
    });
    const first = backend.verifyAudit();
    const second = backend.verifyAudit();
    finish({ valid: true, anchored: false, checked: 1, head: { sequenceNumber: 1n, hash: "ab" } });
    expect(await Promise.all([first, second])).toEqual([
      { status: "verified", entries: "1" },
      { status: "verified", entries: "1" },
    ]);
    expect(scans).toBe(1);
    // A later request runs a fresh verification.
    const third = backend.verifyAudit();
    finish({ valid: true, anchored: false, checked: 1, head: { sequenceNumber: 1n, hash: "ab" } });
    await third;
    expect(scans).toBe(2);
  });
});

describe("formatCount", () => {
  it("formats like the design regardless of the host locale", () => {
    expect(formatCount(14_392)).toBe("14,392");
    expect(formatCount(14_392n)).toBe("14,392");
  });
});

describe("one version of the register", () => {
  const ROW: PolicyVersionDetailRow = {
    versionNumber: 4n,
    requirementText: "Credit officers may read the dossier of clients in their own branch.",
    irHash: "a".repeat(32),
    bundleDigest: "b".repeat(64),
    authorSub: "aigerim@bank.example",
    approverSub: null,
    approvedAt: null,
    createdAt: new Date("2026-11-20T08:30:00.000Z"),
    signatureKeyId: null,
    signatureValue: null,
  };

  function backendReading(
    read: (
      databaseUrl: string,
      versionNumber: number,
    ) => Promise<PolicyVersionDetailRow | undefined>,
  ) {
    return createBackend({ database: DATABASE, readPolicy: read });
  }

  it("asks for the version in the URL and shapes the row it gets", async () => {
    const asked: number[] = [];
    const loaded = await backendReading((_url, versionNumber) => {
      asked.push(versionNumber);
      return Promise.resolve(ROW);
    }).policy(4);
    expect(asked).toEqual([4]);
    expect(loaded.source).toBe("live");
    if (loaded.source !== "live") {
      return;
    }
    expect(loaded.data?.versionNumber).toBe(4);
    expect(loaded.data?.status).toBe("pending");
  });

  it("tells a missing version from a register that did not answer", async () => {
    // These two must not read the same. One is a 404; the other is a screen that says the
    // register is unreachable, and showing 404 for it would claim the version does not exist.
    await expect(backendReading(() => Promise.resolve(undefined)).policy(9)).resolves.toEqual({
      source: "live",
      data: undefined,
    });
    await expect(
      backendReading(() => Promise.reject(new Error("connect ECONNREFUSED"))).policy(9),
    ).resolves.toEqual(DID_NOT_ANSWER);
  });

  it("gives up rather than hang a page on a read that never settles", async () => {
    await expect(
      backendReading(() => new Promise<never>(() => undefined)).policy(1),
    ).resolves.toEqual(DID_NOT_ANSWER);
  }, 10_000);

  it("names the live server only when it is enforcing this version's IR", async () => {
    const read = (): Promise<PolicyVersionDetailRow> => Promise.resolve(ROW);
    const mine = await backendReading(read).policy(4, {
      irHash: ROW.irHash,
      serverLabel: "credit-dossier",
    });
    const other = await backendReading(read).policy(4, {
      irHash: "c".repeat(32),
      serverLabel: "credit-dossier",
    });
    expect(mine.source === "live" ? mine.data?.deployedServer : undefined).toBe("credit-dossier");
    expect(other.source === "live" ? other.data?.deployedServer : undefined).toBeUndefined();
  });
});

describe("the decisions the screen reads", () => {
  const AT = "2026-11-25T10:15:30.123Z";

  function rows(): readonly AuditRow[] {
    return [
      {
        sequenceNumber: 2n,
        requestId: "req-1",
        eventType: "authorize",
        toolName: "credit-dossier-read",
        occurredAt: new Date(AT),
        payload: {
          kind: "authorize",
          requestId: "req-1",
          toolName: "credit-dossier-read",
          decision: "allow",
          reasons: ["permit-0001"],
          agentId: "credit-bot",
          timestamp: AT,
        },
      },
      {
        sequenceNumber: 3n,
        requestId: "req-1",
        eventType: "upstream_ok",
        toolName: "credit-dossier-read",
        occurredAt: new Date(AT),
        payload: {
          kind: "upstream_ok",
          requestId: "req-1",
          toolName: "credit-dossier-read",
          timestamp: AT,
        },
      },
    ];
  }

  it("shapes what the chain returned", async () => {
    const asked: number[] = [];
    const loaded = await createBackend({
      database: DATABASE,
      readDecisions: (_url, limit) => {
        asked.push(limit);
        return Promise.resolve(rows());
      },
    }).decisions();
    expect(asked).toEqual([50]);
    expect(loaded.source).toBe("live");
    if (loaded.source !== "live") {
      return;
    }
    expect(loaded.data.rows).toHaveLength(1);
    expect(loaded.data.rows[0]?.outcome).toEqual({ kind: "ok" });
    expect(loaded.data.unreadable).toBe(0);
  });

  it("bounds the limit a caller asks for", async () => {
    const asked: number[] = [];
    const backend = createBackend({
      database: DATABASE,
      readDecisions: (_url, limit) => {
        asked.push(limit);
        return Promise.resolve([]);
      },
    });
    for (const limit of [1, 10, 50, 500, 0, -5, 1.5, Number.NaN]) {
      await backend.decisions(limit);
    }
    expect(asked).toEqual([1, 10, 50, 50, 1, 1, 50, 50]);
  });

  it("answers unavailable for a chain that failed or never settled, never a fixture", async () => {
    await expect(
      createBackend({
        database: DATABASE,
        readDecisions: () => Promise.reject(new Error("connect ECONNREFUSED")),
      }).decisions(),
    ).resolves.toEqual(DID_NOT_ANSWER);
    await expect(
      createBackend({
        database: DATABASE,
        readDecisions: () => new Promise<never>(() => undefined),
      }).decisions(),
    ).resolves.toEqual(DID_NOT_ANSWER);
  }, 10_000);

  it("answers an empty chain as empty, not as unavailable", async () => {
    await expect(
      createBackend({ database: DATABASE, readDecisions: () => Promise.resolve([]) }).decisions(),
    ).resolves.toEqual({ source: "live", data: { rows: [], unreadable: 0 } });
  });
});

describe("a row of the chain the screen cannot read", () => {
  it("is counted, not quietly dropped from the sample", async () => {
    // On an audit screen a row nobody can read is itself a finding. Swallowing it would shrink the
    // sample the summary is computed over, which is the one number on that screen that has to add
    // up, and a garbled or tampered row would vanish from the very table meant to show the log.
    const loaded = await createBackend({
      database: DATABASE,
      readDecisions: () =>
        Promise.resolve([
          {
            sequenceNumber: 1n,
            requestId: "req-broken",
            eventType: "authorize",
            toolName: "credit-dossier-read",
            occurredAt: new Date("2026-11-25T10:15:30.123Z"),
            payload: undefined,
          },
        ]),
    }).decisions();
    expect(loaded).toEqual({ source: "live", data: { rows: [], unreadable: 1 } });
  });
});

describe("who may change a policy", () => {
  function row(
    sub: string,
    roles: unknown,
    active = true,
  ): Parameters<typeof readOperators>[0][number] {
    return {
      sub,
      email: sub,
      roles,
      provider: "password",
      active,
      createdAt: new Date("2026-11-01T08:00:00.000Z"),
    };
  }

  it("reads the register and reports the rows it could not", async () => {
    const loaded = await createBackend({
      database: DATABASE,
      readOperators: () =>
        Promise.resolve([
          row("aigerim@bank.example", ["admin"]),
          row("dauren@bank.example", ["operator", "reviewer"], false),
          row("ghost@bank.example", ["root"]),
        ]),
    }).operators();

    expect(loaded.source).toBe("live");
    if (loaded.source !== "live") {
      throw new Error("unreachable");
    }
    expect(loaded.data.operators.map((o) => [o.sub, o.role, o.active])).toEqual([
      ["aigerim@bank.example", "admin", true],
      ["dauren@bank.example", "operator", false],
    ]);
    expect(loaded.data.unreadable).toBe(1);
  });

  it("is unavailable with no database, and never a sample team", async () => {
    // A made-up person beside a role that may change a bank's policy is the worst demo data in
    // the product, so this loader has no fixture branch at all.
    expect(await createBackend({ database: { kind: "absent" } }).operators()).toEqual(
      NOT_CONFIGURED,
    );
    expect(await createBackend({ database: { kind: "invalid" } }).operators()).toEqual(
      MISCONFIGURED,
    );
  });

  it("is unavailable when the read fails or hangs, and says nothing more", async () => {
    const throwing = createBackend({
      database: DATABASE,
      readOperators: () => Promise.reject(new Error("relation operator_accounts does not exist")),
    });
    expect(await throwing.operators()).toEqual(DID_NOT_ANSWER);

    const hanging = createBackend({
      database: DATABASE,
      readOperators: () => new Promise(() => undefined),
    });
    expect(await hanging.operators()).toEqual(DID_NOT_ANSWER);
  });

  it("answers an empty register as empty rather than as unavailable", async () => {
    const loaded = await createBackend({
      database: DATABASE,
      readOperators: () => Promise.resolve([]),
    }).operators();
    expect(loaded).toEqual({ source: "live", data: { operators: [], unreadable: 0 } });
  });
});

describe("the admission register", () => {
  const APP = "app_AAAAAAAAAAAAAAAAAAAAAA";

  it("never answers from a fixture", async () => {
    const demo = createBackend({ database: { kind: "absent" } });
    await expect(demo.admissions("all")).resolves.toEqual(NOT_CONFIGURED);
    await expect(demo.admission(APP)).resolves.toEqual(NOT_CONFIGURED);
    await expect(demo.admissionSignals(APP)).resolves.toEqual(NOT_CONFIGURED);
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.admissions("deferred")).resolves.toEqual(MISCONFIGURED);
    await expect(broken.admission(APP)).resolves.toEqual(MISCONFIGURED);
    await expect(broken.admissionSignals(APP)).resolves.toEqual(MISCONFIGURED);
  });

  it("passes the filter and the search through, and says when the read failed", async () => {
    const seen: unknown[] = [];
    const backend = createBackend({
      database: DATABASE,
      readAdmissions: (_url, filter, search) => {
        seen.push([filter, search]);
        return Promise.resolve([]);
      },
      readAdmission: () => Promise.resolve(undefined),
      readAdmissionSignals: () => Promise.reject(new Error("down")),
    });
    await expect(backend.admissions("approved", "Kaspi")).resolves.toEqual({
      source: "live",
      data: [],
    });
    expect(seen).toEqual([["approved", "Kaspi"]]);
    // No such application is an answer, not a failure.
    await expect(backend.admission(APP)).resolves.toEqual({ source: "live", data: undefined });
    await expect(backend.admissionSignals(APP)).resolves.toEqual({
      source: "unavailable",
      reason: "did_not_answer",
    });
  });
});
