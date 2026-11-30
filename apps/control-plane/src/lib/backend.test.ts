import type { VerifyReport } from "@mcpshield/audit";
import { describe, expect, it } from "vitest";

import { readDatabaseConfig, readModelConfig } from "@/env";

import { createBackend, parseId, showsDemoData, type AuditStore } from "./backend";
import type { PolicyVersionDetailRow } from "./policies";
import { AUDIT_HEAD_FIXTURE } from "./fixtures";
import { formatCount } from "./format";

const DATABASE = { kind: "present", value: "postgres://u:p@127.0.0.1:5432/d" } as const;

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

  it("serve demo data, labelled as fixtures", () => {
    expect(demo.server("credit-dossier")?.data.activity).toHaveLength(7);
    expect(demo.evidence("credit-dossier")?.data.files).toHaveLength(6);
    expect(showsDemoData(demo.server("credit-dossier") as { readonly source: "fixture" })).toBe(
      true,
    );
  });

  it("never answer the policy list from a fixture", async () => {
    // The register exists, so there is nothing to stand in for it. An unconfigured database is
    // a screen that says so, not a screen showing rules the bank never approved.
    await expect(demo.policies()).resolves.toEqual({ source: "unavailable" });
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.policies()).resolves.toEqual({ source: "unavailable" });
  });

  it("never answer one version from a fixture either", async () => {
    await expect(demo.policy(1)).resolves.toEqual({ source: "unavailable" });
    const broken = createBackend({ database: { kind: "invalid" } });
    await expect(broken.policy(1)).resolves.toEqual({ source: "unavailable" });
  });

  it.each(["nope", "Credit-Dossier", "../credit-dossier", "", 42, undefined])(
    "answers 404 for the id %o",
    (id) => {
      expect(demo.server(id)).toBeUndefined();
      expect(demo.evidence(id)).toBeUndefined();
    },
  );

  it("parses route ids strictly", () => {
    expect(parseId("credit-dossier")).toBe("credit-dossier");
    expect(parseId("credit dossier")).toBeUndefined();
  });
});

describe("audit head", () => {
  it("is the fixture only when no database is configured", async () => {
    const backend = createBackend({ database: { kind: "absent" } });
    expect(await backend.auditHead()).toEqual({ source: "fixture", data: AUDIT_HEAD_FIXTURE });
    expect(await backend.verifyAudit()).toEqual({ status: "demo" });
  });

  it("is unavailable, not the fixture, when the configuration is invalid", async () => {
    const backend = createBackend({ database: { kind: "invalid" } });
    expect(await backend.auditHead()).toEqual({ source: "unavailable" });
    expect(await backend.verifyAudit()).toEqual({ status: "unavailable" });
  });

  it("is unavailable, not the fixture, when the configured database fails", async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => failingStore("throws"),
    });
    expect(await backend.auditHead()).toEqual({ source: "unavailable" });
    expect(await backend.verifyAudit()).toEqual({ status: "unavailable" });
  });

  it("gives up on a hanging database after its deadline", { timeout: 10_000 }, async () => {
    const backend = createBackend({
      database: DATABASE,
      openAuditStore: () => failingStore("hangs"),
    });
    const started = performance.now();
    expect(await backend.auditHead()).toEqual({ source: "unavailable" });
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
    ).resolves.toEqual({ source: "unavailable" });
  });

  it("gives up rather than hang a page on a read that never settles", async () => {
    await expect(
      backendReading(() => new Promise<never>(() => undefined)).policy(1),
    ).resolves.toEqual({ source: "unavailable" });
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
