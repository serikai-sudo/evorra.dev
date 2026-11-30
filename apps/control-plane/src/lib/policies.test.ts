import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  bareIrHash,
  countPolicies,
  hashPrefix,
  policyName,
  policyStatus,
  requirementHash,
  toPolicySummary,
  type PolicyVersionRow,
} from "./policies";

/**
 * Everything the policy list displays is derived here, so this is where the derivation is pinned.
 * Two things matter most: a requirement written by a person cannot carry hidden characters onto
 * the screen, and a version is only called deployed when it really is the one being enforced.
 */

const IR_HASH = "a".repeat(32);
const OTHER_IR_HASH = "b".repeat(32);

function row(overrides: Partial<PolicyVersionRow> = {}): PolicyVersionRow {
  return {
    versionNumber: 7n,
    requirementText: "Credit officers may read the dossier of clients in their own branch.",
    irHash: IR_HASH,
    bundleDigest: "c".repeat(64),
    authorSub: "aigerim@bank.example",
    approverSub: null,
    approvedAt: null,
    createdAt: new Date("2026-11-20T08:30:00.000Z"),
    ...overrides,
  };
}

describe("the name of a policy", () => {
  it("is the opening words, not the whole requirement", () => {
    expect(policyName("Credit officers may read the dossier of clients in their own branch.")).toBe(
      "Credit officers may read the dossier of clients in…",
    );
    expect(policyName("Short rule.")).toBe("Short rule.");
  });

  it("drops control and bidi characters rather than rendering them", () => {
    // A right to left override would reorder the words after it on an operator's screen, and a
    // zero width space would hide a word break. The register's CHECK does not constrain this
    // column, so the screen has to.
    for (const [raw, expected] of [
      ["Read‮dossier", "Readdossier"],
      ["Read​dossier", "Readdossier"],
      ["Read\u0000dossier", "Readdossier"],
      ["Read﻿dossier", "Readdossier"],
      ["Read⁦dossier", "Readdossier"],
    ] as const) {
      expect(policyName(raw), JSON.stringify(raw)).toBe(expected);
    }
  });

  it("collapses the whitespace a textarea leaves behind", () => {
    expect(policyName("  Read   the\n\ndossier  ")).toBe("Read the dossier");
  });

  it("names a requirement that is empty or not text at all", () => {
    for (const value of ["", "   ", "​‮", undefined, null, 42, {}]) {
      expect(policyName(value), JSON.stringify(value)).toBe("Untitled policy");
    }
  });

  it("stays short enough for a table row", () => {
    const name = policyName("word ".repeat(80));
    expect(name.length).toBeLessThanOrEqual(77);
    expect(name.endsWith("…")).toBe(true);
  });
});

describe("the digests a row shows", () => {
  it("shortens a digest to its opening digits", () => {
    expect(hashPrefix("0123456789abcdef")).toBe("01234567");
    expect(hashPrefix(undefined)).toBe("");
  });

  it("hashes the requirement the way the signed artifact does", () => {
    const text = "Credit officers may read the dossier.";
    // Computed independently from the definition, not from the function under test.
    const expected = createHash("sha256").update(text, "utf8").digest("hex");
    expect(requirementHash(text)).toBe(expected);
  });

  it("reads the live server's IR address in the spelling the register stores", () => {
    expect(bareIrHash(`ir-${IR_HASH}`)).toBe(IR_HASH);
    expect(bareIrHash(IR_HASH)).toBe(IR_HASH);
    for (const value of [undefined, null, 42, "ir-", "ir-zzzz", `ir-${"a".repeat(31)}`, ""]) {
      expect(bareIrHash(value), JSON.stringify(value)).toBeUndefined();
    }
  });
});

describe("the status of a version", () => {
  it("is pending without an approver and approved with one", () => {
    expect(policyStatus({ approverSub: null, irHash: IR_HASH })).toBe("pending");
    expect(policyStatus({ approverSub: "dana@bank.example", irHash: IR_HASH })).toBe("approved");
  });

  it("is deployed when the live server is enforcing this very IR", () => {
    expect(
      policyStatus({ approverSub: "dana@bank.example", irHash: IR_HASH, deployedIrHash: IR_HASH }),
    ).toBe("deployed");
    // Deployed outranks approved: both are true, and the more specific fact is the useful one.
    expect(policyStatus({ approverSub: null, irHash: IR_HASH, deployedIrHash: IR_HASH })).toBe(
      "deployed",
    );
  });

  it("claims nothing when the composition has not started or is enforcing another policy", () => {
    expect(policyStatus({ approverSub: null, irHash: IR_HASH, deployedIrHash: undefined })).toBe(
      "pending",
    );
    expect(
      policyStatus({
        approverSub: "dana@bank.example",
        irHash: IR_HASH,
        deployedIrHash: OTHER_IR_HASH,
      }),
    ).toBe("approved");
  });
});

describe("a row of the list", () => {
  it("carries the approver and the instant only when the version is approved", () => {
    const pending = toPolicySummary(row(), undefined);
    expect(pending.approverSub).toBeUndefined();
    expect(pending.approvedAt).toBeUndefined();
    expect(pending.deployedServer).toBeUndefined();
    expect(pending.status).toBe("pending");
    expect(pending.versionNumber).toBe(7);

    const approved = toPolicySummary(
      row({ approverSub: "dana@bank.example", approvedAt: new Date("2026-11-21T09:15:00.000Z") }),
      undefined,
    );
    expect(approved.approverSub).toBe("dana@bank.example");
    expect(approved.approvedAt).toBe("2026-11-21T09:15:00.000Z");
    expect(approved.status).toBe("approved");
  });

  it("names the server only for the version that server is enforcing", () => {
    const deployed = { irHash: IR_HASH, serverLabel: "credit-dossier" };
    expect(toPolicySummary(row(), deployed).deployedServer).toBe("credit-dossier");
    expect(
      toPolicySummary(row({ irHash: OTHER_IR_HASH }), deployed).deployedServer,
    ).toBeUndefined();
  });

  it("shows prefixes of the digests and never the whole requirement", () => {
    const summary = toPolicySummary(
      row({ requirementText: "secret-token-4111111111111111" }),
      undefined,
    );
    expect(summary.irHashPrefix).toBe("aaaaaaaa");
    expect(summary.bundleDigestPrefix).toBe("cccccccc");
    expect(summary.requirementHashPrefix).toHaveLength(8);
    // The name is the opening words, so a short requirement does appear; the digest does not
    // leak and the hash is of the text, not the text.
    expect(summary.requirementHashPrefix).not.toContain("4111");
  });

  it("is frozen and derived the same way every time", () => {
    const first = toPolicySummary(row(), undefined);
    expect(Object.isFrozen(first)).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(toPolicySummary(row(), undefined))).toBe(JSON.stringify(first));
    }
  });
});

describe("the counters above the table", () => {
  it("count each state on its own", () => {
    const policies = [
      { status: "deployed" },
      { status: "approved" },
      { status: "pending" },
      { status: "pending" },
      { status: "blocked" },
    ] as const;
    expect(countPolicies(policies)).toEqual({ deployed: 1, drafts: 2, blocked: 1 });
    expect(countPolicies([])).toEqual({ deployed: 0, drafts: 0, blocked: 0 });
  });
});
