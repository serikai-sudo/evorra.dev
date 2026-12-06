import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  bareIrHash,
  countPolicies,
  hashPrefix,
  policyName,
  policyStatus,
  parseVersionNumber,
  POLICY_STATUS_LABEL,
  POLICY_STATUS_TONE,
  requirementHash,
  safeRequirementText,
  toPolicyDetail,
  toPolicySummary,
  utcInstant,
  type PolicyStatus,
  type PolicyVersionDetailRow,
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

  it("is deployed when an approved version is the one the live server enforces", () => {
    expect(
      policyStatus({ approverSub: "dana@bank.example", irHash: IR_HASH, deployedIrHash: IR_HASH }),
    ).toBe("deployed");
  });

  it("stays pending when the endpoint enforces the IR of a version nobody approved", () => {
    // The endpoint compiles its policy from the application's own sample rule, not from the
    // register, so a version proposed a second ago can carry the IR address the endpoint is
    // already serving. Reading that as "deployed" would have this screen state that four eyes
    // was satisfied while the same screen shows the approver missing.
    expect(policyStatus({ approverSub: null, irHash: IR_HASH, deployedIrHash: IR_HASH })).toBe(
      "pending",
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

  it("names the server for whichever version it enforces, approved or not", () => {
    const deployed = { irHash: IR_HASH, serverLabel: "credit-dossier" };
    // The match is a fact about the endpoint and is reported on its own. What it does not do is
    // move the status: this row is still awaiting approval.
    const pending = toPolicySummary(row(), deployed);
    expect(pending.deployedServer).toBe("credit-dossier");
    expect(pending.status).toBe("pending");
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

function detailRow(overrides: Partial<PolicyVersionDetailRow> = {}): PolicyVersionDetailRow {
  return { ...row(), signatureKeyId: null, signatureValue: null, ...overrides };
}

/** 64 bytes, as the register's CHECK demands of a signature. */
const SIGNATURE = new Uint8Array(64).fill(7);
const KEY_ID = "f".repeat(32);

describe("the rule as the detail screen renders it", () => {
  it("keeps the operator's line breaks and drops everything invisible", () => {
    expect(safeRequirementText("Credit officers may read dossiers.\nNot after 18:00.")).toBe(
      "Credit officers may read dossiers.\nNot after 18:00.",
    );
    // A right to left override would reorder the words after it; a tab or a vertical tab would
    // move the text without being visible in the row it came from.
    expect(safeRequirementText("Read\u202edossier\tnow\u000bhere")).toBe("Readdossiernowhere");
    expect(safeRequirementText("Read\u200bdossier")).toBe("Readdossier");
    expect(safeRequirementText("line\r\nbreak")).toBe("line\nbreak");
    expect(safeRequirementText("  padded  \n  lines  ")).toBe("padded\n  lines");
  });

  it("answers with nothing for anything that is not text", () => {
    for (const value of [undefined, null, 42, {}, []]) {
      expect(safeRequirementText(value), JSON.stringify(value)).toBe("");
    }
  });
});

describe("one version in full", () => {
  it("is pending and unsigned when only the author has acted", () => {
    const detail = toPolicyDetail(detailRow(), undefined);
    expect(detail.status).toBe("pending");
    expect(detail.signed).toBe(false);
    expect(detail.signatureKeyId).toBeUndefined();
    expect(detail.approverSub).toBeUndefined();
    expect(detail.approvedAt).toBeUndefined();
    expect(detail.createdAt).toBe("2026-11-20T08:30:00.000Z");
    expect(detail.requirementText).toContain("Credit officers");
  });

  it("is signed only when the key and the bytes are both there", () => {
    expect(
      toPolicyDetail(
        detailRow({
          approverSub: "dana@bank.example",
          approvedAt: new Date("2026-11-21T09:15:00.000Z"),
          signatureKeyId: KEY_ID,
          signatureValue: SIGNATURE,
        }),
        undefined,
      ),
    ).toMatchObject({
      status: "approved",
      signed: true,
      signatureKeyId: KEY_ID,
      approverSub: "dana@bank.example",
      approvedAt: "2026-11-21T09:15:00.000Z",
    });
    // The schema keeps the four approval columns all null or all set, so a half-signed row is not
    // reachable; if one ever appears, it is not called signed.
    for (const half of [
      { signatureKeyId: KEY_ID, signatureValue: null },
      { signatureKeyId: null, signatureValue: SIGNATURE },
    ]) {
      const detail = toPolicyDetail(detailRow(half), undefined);
      expect(detail.signed, JSON.stringify(Object.keys(half))).toBe(false);
      expect(detail.signatureKeyId).toBeUndefined();
    }
  });

  it("carries the full digests, not prefixes, because this is where they are compared", () => {
    const detail = toPolicyDetail(detailRow(), undefined);
    expect(detail.irHash).toHaveLength(32);
    expect(detail.bundleDigest).toHaveLength(64);
    expect(detail.requirementHash).toHaveLength(64);
    expect(detail.requirementHash).toBe(requirementHash(detailRow().requirementText));
  });

  it("names the server it is enforced by, without calling an unapproved version deployed", () => {
    const deployed = { irHash: IR_HASH, serverLabel: "credit-dossier" };
    expect(toPolicyDetail(detailRow(), deployed)).toMatchObject({
      status: "pending",
      deployedServer: "credit-dossier",
    });
    expect(
      toPolicyDetail(
        detailRow({
          approverSub: "dana@bank.example",
          approvedAt: new Date("2026-11-21T09:15:00.000Z"),
          signatureKeyId: KEY_ID,
          signatureValue: SIGNATURE,
        }),
        deployed,
      ),
    ).toMatchObject({ status: "deployed", deployedServer: "credit-dossier" });
    expect(
      toPolicyDetail(detailRow({ irHash: OTHER_IR_HASH }), deployed).deployedServer,
    ).toBeUndefined();
  });

  it("is frozen and derived the same way every time", () => {
    const first = toPolicyDetail(detailRow(), undefined);
    expect(Object.isFrozen(first)).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(toPolicyDetail(detailRow(), undefined))).toBe(JSON.stringify(first));
    }
  });

  it("never carries the signature bytes", () => {
    const detail = toPolicyDetail(
      detailRow({
        approverSub: "dana@bank.example",
        approvedAt: new Date("2026-11-21T09:15:00.000Z"),
        signatureKeyId: KEY_ID,
        signatureValue: SIGNATURE,
      }),
      undefined,
    );
    expect(JSON.stringify(detail)).not.toContain("7,7,7");
    expect(Object.keys(detail)).not.toContain("signatureValue");
  });
});

describe("the version number in a URL", () => {
  it("accepts the spelling the register uses and nothing else", () => {
    expect(parseVersionNumber("1")).toBe(1);
    expect(parseVersionNumber("9007199254740991")).toBe(9_007_199_254_740_991);
    for (const value of [
      "0",
      "01",
      "+1",
      "-1",
      "1.0",
      "1e3",
      " 1",
      "1 ",
      "",
      "abc",
      "١",
      "9007199254740992",
      "10000000000000000",
      1,
      undefined,
      null,
      {},
    ]) {
      expect(parseVersionNumber(value), JSON.stringify(value)).toBeUndefined();
    }
  });
});

describe("an instant on a screen", () => {
  it("is UTC to the second, with no locale in it", () => {
    expect(utcInstant("2026-11-21T09:15:30.123Z")).toBe("2026-11-21 09:15:30 UTC");
    expect(utcInstant(undefined)).toBe("–");
    for (const value of ["", "not a date", "2026-13-40T00:00:00Z"]) {
      expect(utcInstant(value), value).toBe("–");
    }
  });
});

describe("the status vocabulary", () => {
  it("covers every status once, on both screens", () => {
    const statuses: readonly PolicyStatus[] = ["approved", "pending", "deployed", "blocked"];
    expect(Object.keys(POLICY_STATUS_TONE).sort()).toEqual([...statuses].sort());
    expect(Object.keys(POLICY_STATUS_LABEL).sort()).toEqual([...statuses].sort());
  });
});
