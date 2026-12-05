import { inWorkspace } from "./workspace-context";
import { generateKeyPairSync } from "node:crypto";

import type { SignedCheckpoint } from "@mcpshield/audit";
import {
  ATTESTATION_BACKING,
  CLAIMED_ATTESTATIONS,
  createEd25519SignerFromKeys,
  createEd25519VerifierFromKeys,
  sealCheckpoint,
  sealToolManifest,
  verifyPassport,
  type PassportV2,
  type Signer,
  type Verifier,
  type VerifyReport,
} from "@mcpshield/evidence";
import {
  buildToolManifest,
  canonicalDigest,
  cedarLowering,
  contentId,
  DOMAIN_REGISTRY,
  FORMALLY_VERIFIABLE_IDS,
  INVARIANT_REASONS,
  liftToIR,
  REGISTRY_ID,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { aroundAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import { buildLivePassport, resetLivePassport } from "./live-passport";
import type { LiveMcpServer } from "./mcp-server";
import {
  attestationRows,
  claimRows,
  coverageView,
  failureRows,
  invariantRows,
  nestedRows,
  verifyLines,
} from "./passport-view";

/**
 * What the regulator's screen says about a real signed passport.
 *
 * The document is built once here, from a real compiler run and a real twenty-attack corpus, so
 * every row below is shaped from a document that exists rather than from a literal. What is being
 * held to account is the rule this whole screen rests on: a value is never shown without whatever
 * says how much it is worth.
 */

const CLOCK = { now: () => new Date("2026-11-29T09:00:00.000Z") };

let ir: SecurityPolicyIR;
let signer: Signer;
let verifier: Verifier;
let checkpoint: SignedCheckpoint;
let live: LiveMcpServer;
let passport: PassportV2;
let report: VerifyReport;

beforeAll(async () => {
  const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error("lift");
  }
  ir = lifted.ir;
  const lowered = cedarLowering.lower(ir);
  if (!lowered.ok) {
    throw new Error("lower");
  }
  const keys = generateKeyPairSync("ed25519");
  const privateKey = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKey = keys.publicKey.export({ type: "spki", format: "pem" }).toString();
  const signerResult = createEd25519SignerFromKeys({ privateKey });
  const verifierResult = createEd25519VerifierFromKeys({ publicKey });
  if (!signerResult.ok || !verifierResult.ok) {
    throw new Error("keys");
  }
  signer = signerResult.signer;
  verifier = verifierResult.verifier;

  const bindings = Object.keys(
    VOCABULARY.actions.reduce<Record<string, true>>((all, action) => {
      all[action.id] = true;
      return all;
    }, {}),
  ).map((tool) => ({ tool, implId: `demo-${tool}`, version: "1.0.0" }));
  const spec = buildToolManifest(ir, { bindings });
  if (!spec.ok) {
    throw new Error(spec.code);
  }
  const manifest = sealToolManifest(spec.spec, { signer, clock: CLOCK });
  // `version` and `recordedAt` are the seal's to supply; the hash is 64 hex digits.
  const sealedCheckpoint = sealCheckpoint(
    { sequenceNumber: 42, hash: "7c".repeat(32) },
    { signer, clock: CLOCK },
  );
  if (!manifest.ok) {
    throw new Error(`manifest ${manifest.code}`);
  }
  if (!sealedCheckpoint.ok) {
    throw new Error(`checkpoint ${sealedCheckpoint.code}`);
  }
  checkpoint = sealedCheckpoint.signed;

  live = {
    mechanisms: { identity: true, manifest: true, audit: true, resilience: true },
    evidence: {
      requirement: SAMPLE_REQUIREMENT,
      ir,
      bundle: lowered.output,
      manifest: manifest.manifest,
      signer,
      verifier,
    },
    irId: contentId("ir", ir),
  } as unknown as LiveMcpServer;

  resetLivePassport();
  const built = await buildLivePassport({
    live,
    clock: CLOCK.now,
    readCheckpoint: () => Promise.resolve(checkpoint),
  });
  if (!built.ok) {
    throw new Error(built.code);
  }
  passport = built.passport;
  report = verifyPassport(passport, { verifier });
  expect(report.valid).toBe(true);
  expect(canonicalDigest(lowered.output)).toBe(passport.toolManifest?.spec.cedarBundleDigest);
}, 180_000);

beforeEach(() => {
  resetLivePassport();
});

describe("the verification a regulator reads", () => {
  it("passes every line when the document checks out", () => {
    const lines = verifyLines(passport, report);
    expect(lines.every((line) => line.status === "ok")).toBe(true);
    expect(lines.map((line) => line.label)).toContain("signature");
    expect(lines.map((line) => line.label)).toContain("coverage");
    // The signature line names the key that signed it, so a reader can match it to a published one.
    expect(lines.find((line) => line.label === "signature")?.detail).toContain(
      passport.signature?.keyId ?? "none",
    );
    expect(failureRows(report)).toEqual([]);
  });

  it("fails the line the verifier named, and only that one", () => {
    // A document whose coverage was recomputed by hand: every other line still holds, and the
    // screen says which part did not.
    const tampered: PassportV2 = {
      ...passport,
      coverage: { ...passport.coverage, deployGate: "blocked" },
    };
    const broken = verifyPassport(tampered, { verifier });
    expect(broken.valid).toBe(false);
    const lines = verifyLines(tampered, broken);
    const failed = lines.filter((line) => line.status === "fail").map((line) => line.label);
    // The signature covers the digests, so a rewritten section breaks both.
    expect(failed).toContain("coverage");
    expect(lines.find((line) => line.label === "attacks")?.status).toBe("ok");
  });

  it("gives every failure a sentence, and never invents one", () => {
    const rows = failureRows({
      valid: false,
      failures: [
        { code: "bad_signature", detail: "signature" },
        { code: "layer_mismatch:database", detail: "database" },
        { code: "coverage_dishonest:11", detail: "status" },
        { code: "attestation_unbacked:auditIntegrity", detail: "auditIntegrity" },
        { code: "nested_bad_signature:toolManifest", detail: "bad_signature" },
      ],
    });
    expect(rows).toHaveLength(5);
    expect(rows.every((row) => row.text.length > 10)).toBe(true);
    // The suffix the verifier put on the code is kept as it stands: it is data from a closed set.
    expect(rows[1]?.code).toBe("layer_mismatch:database");
    expect(rows[2]?.text).toContain("proven");
  });

  it("never renders a rejected document as a pass", () => {
    const rejected: VerifyReport = {
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    };
    const lines = verifyLines(passport, rejected);
    expect(lines.find((line) => line.label === "signature")?.status).toBe("fail");
    // Not one claim is carried by a document the verifier refused: a bad signature means the
    // sections cannot be trusted to say what they appear to say, so a green row beside a REJECTED
    // verdict would be this screen vouching for a file it just refused.
    const claims = claimRows(passport, rejected);
    expect(claims.every((claim) => !claim.carried)).toBe(true);
    expect(claims.every((claim) => claim.detail.includes("nothing in it is taken as read"))).toBe(
      true,
    );
  });

  it("will not read ok on a line the verifier never got to", () => {
    // `invalid_passport` comes back alone from the schema check: the signature, the layers and the
    // coverage were never examined. A green line there would mean "no failure carried this code",
    // which is not the same as checked, and on this screen those must not look alike.
    for (const code of ["invalid_passport", "verify_error", "invalid_ir"] as const) {
      const stopped = verifyLines(passport, {
        valid: false,
        failures: [{ code, detail: "schema" }],
      });
      expect(
        stopped.every((line) => line.status === "fail"),
        code,
      ).toBe(true);
      expect(
        stopped.every((line) => line.detail.length > 0),
        code,
      ).toBe(true);
      // And the layer lines no longer claim to have been re-derived.
      expect(stopped.find((line) => line.label === "database")?.detail, code).not.toContain(
        "re-derived",
      );
    }
  });

  it("gives every line of the slab a failure that can turn it", () => {
    // Without this, a line could be hard-coded to `ok` and nothing would go red. Each entry is the
    // code the verifier reports for that line, so the mapping is pinned in both directions.
    const cases: readonly (readonly [string, VerifyReport["failures"][number]["code"]])[] = [
      ["signature", "bad_signature"],
      ["policy", "ir_address_mismatch"],
      ["authorization", "layer_mismatch:cedar"],
      ["database", "layer_mismatch:database"],
      ["network", "layer_mismatch:network"],
      ["data flow", "layer_mismatch:dataFlow"],
      ["cross-layer", "not_consistent"],
      ["cross-layer", "not_fully_enforced"],
      ["digests", "digest_mismatch"],
      ["attacks", "attacks_incomplete"],
      ["coverage", "coverage_mismatch"],
      ["coverage", "coverage_dishonest:11"],
      ["attestations", "attestation_unbacked:toolManifest"],
      ["nested documents", "nested_bad_signature:toolManifest"],
      ["nested documents", "nested_ir_mismatch:toolManifest"],
    ];
    for (const [label, code] of cases) {
      const lines = verifyLines(passport, { valid: false, failures: [{ code, detail: "x" }] });
      const line = lines.find((candidate) => candidate.label === label);
      expect(line?.status, `${label} by ${code}`).toBe("fail");
      // And only that line: one failure must not blacken the whole slab.
      expect(
        lines.filter((candidate) => candidate.status === "fail"),
        code,
      ).toHaveLength(1);
    }
  });
});

describe("what the document proves", () => {
  it("ties each claim to the field that carries it", () => {
    const rows = claimRows(passport, report);
    expect(rows).toHaveLength(4);
    expect(rows.every((row) => row.carried)).toBe(true);
    expect(rows[1]?.detail).toContain("42");
    expect(rows[2]?.detail).toContain(`${String(passport.attacks.defeated)} of`);
  });

  it("says a claim is not carried rather than dropping it", async () => {
    // No checkpoint in hand: the chain claim is absent from the document, and the row says so
    // instead of quietly disappearing, because a missing guarantee is information too.
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(undefined),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    const rows = claimRows(built.passport, verifyPassport(built.passport, { verifier }));
    expect(rows).toHaveLength(4);
    expect(rows[1]?.carried).toBe(false);
    expect(rows[1]?.detail).toContain("claims nothing about the chain");
  }, 180_000);
});

describe("coverage of the 25 domains", () => {
  it("carries all 25, in registry order, grouped by priority", () => {
    const view = coverageView(passport.coverage);
    const ids = view.byPriority.flatMap((group) => group.rows.map((row) => row.id));
    expect(ids).toHaveLength(25);
    expect(new Set(ids).size).toBe(25);
    expect(view.byPriority.map((group) => group.priority)).toEqual(["A", "B", "C"]);
    expect(view.byPriority[0]?.rows).toHaveLength(14);
    expect(view.byPriority[1]?.rows).toHaveLength(7);
    expect(view.byPriority[2]?.rows).toHaveLength(4);
    // Within a group, the registry's own order.
    const groupA = view.byPriority[0]?.rows.map((row) => row.id) ?? [];
    expect(groupA).toEqual(
      DOMAIN_REGISTRY.filter((domain) => domain.priority === "A").map((domain) => domain.id),
    );
  });

  it("labels a domain with the registry's title, and guards the join", () => {
    const view = coverageView(passport.coverage);
    expect(view.registryMatches).toBe(true);
    expect(view.byPriority[0]?.rows[0]?.title).toBe("Authorization (Cedar)");

    // A report about a different model of the 25 domains must not be labelled with this one's
    // words: the report carries no titles, so the slug is all that can honestly be shown.
    const foreign = coverageView({ ...passport.coverage, registryId: "registry-00000000" });
    expect(foreign.registryMatches).toBe(false);
    expect(foreign.byPriority[0]?.rows[0]?.title).toBe("authorization-cedar");
    // Every row, not just the first: a partial join would label some domains with another
    // model's words and leave the reader no way to tell which.
    const titles = foreign.byPriority.flatMap((group) => group.rows.map((row) => row.title));
    const slugs = foreign.byPriority.flatMap((group) => group.rows.map((row) => row.slug));
    expect(titles).toEqual(slugs);
  });

  it("prints proven only where a proof can discharge it", () => {
    const view = coverageView(passport.coverage);
    const proven = view.byPriority
      .flatMap((group) => group.rows)
      .filter((row) => row.status === "proven");
    expect(proven.map((row) => row.id)).toEqual([...FORMALLY_VERIFIABLE_IDS]);
    expect(proven.every((row) => row.tone === "proven")).toBe(true);
  });

  it("refuses a proven status for a domain no proof can discharge", () => {
    // The report refuses it and so does the verifier; this is the third refusal, on the screen.
    const dishonest = coverageView({
      ...passport.coverage,
      domains: passport.coverage.domains.map((domain) =>
        domain.domainId === "11" ? { ...domain, status: "proven" as const } : domain,
      ),
    });
    const row = dishonest.byPriority
      .flatMap((group) => group.rows)
      .find((candidate) => candidate.id === "11");
    expect(row?.status).toBe("enforced");
    expect(row?.tone).toBe("enforced");
  });

  it("tells a derived code from the producer's word", () => {
    const rows = coverageView(passport.coverage).byPriority.flatMap((group) => group.rows);
    const byId = new Map(rows.map((row) => [row.id, row]));
    // 01 to 04 are re-derived by the verifier for itself.
    expect(byId.get("01")?.derived).toBe(true);
    expect(byId.get("01")?.backedBy).toContain("cross_layer");
    // 05, 06, 15 and 22 rest on an attestation this package checked nothing of.
    for (const id of ["05", "06", "15", "22"]) {
      expect(byId.get(id)?.derived, id).toBe(false);
      expect(
        byId.get(id)?.backedBy.some((code) => code.startsWith("signed_")),
        id,
      ).toBe(true);
    }
    // A domain nothing backs is not "derived" either, because there is nothing to derive from.
    expect(byId.get("20")?.derived).toBe(false);
    expect(byId.get("20")?.backedBy).toEqual(["none"]);
  });

  it("never shows a clear gate without the count it does not cover", () => {
    const view = coverageView(passport.coverage);
    expect(view.gate).toBe("clear");
    expect(view.blockers).toEqual([]);
    // Six of the fourteen priority-A domains are enforced by nothing, and the gate is still clear,
    // because it judges only the derived layers, the two proof invariants and a profile's
    // mandatory requirements. The number is part of the verdict.
    expect(view.uncoveredA).toBe(6);
    expect(view.byStatus).toEqual({ proven: 4, enforced: 4, specified: 0, not_enforced: 17 });
  });

  it("names every blocker of a blocked gate", () => {
    const blocked = coverageView({
      ...passport.coverage,
      deployGate: "blocked",
      blockers: [
        { reason: "layer_not_enforced", domainId: "02" },
        {
          reason: "invariant_refuted",
          invariant: "effective_rights_subset_user",
          domainIds: ["01", "05"],
        },
      ],
    });
    expect(blocked.gate).toBe("blocked");
    expect(blocked.blockers).toHaveLength(2);
    expect(blocked.blockers[0]).toContain("domain 02");
    expect(blocked.blockers[1]).toContain("effective_rights_subset_user");
    expect(blocked.blockers[1]).toContain("01, 05");
  });
});

describe("the nine statements that cut across domains", () => {
  it("carries all nine with a status and a ground for it", () => {
    const rows = invariantRows(passport.coverage);
    expect(rows).toHaveLength(9);
    expect(rows.every((row) => row.reasonText.length > 0)).toBe(true);
  });

  it("never lets a platform invariant read as enforced without its reason", () => {
    // The landmine: `control_plane_integrity` reads `enforced` while domain 20 reads
    // `not_enforced`, because a platform invariant reads `enforced` whether or not anything
    // attested it. Only the reason tells them apart, so the row must carry it.
    const rows = invariantRows(passport.coverage);
    const control = rows.find((row) => row.id === "control_plane_integrity");
    expect(control?.status).toBe("enforced");
    expect(control?.reason).toBe("partial_mechanism");
    expect(control?.reasonText).toContain("nothing attested it");
    expect(control?.proved).toBe(false);

    const audit = rows.find((row) => row.id === "audit_trail_integrity");
    expect(audit?.status).toBe("enforced");
    expect(audit?.reason).toBe("verified_mechanism");
    // Same status, different ground. A row showing only the status would make these one thing.
    expect(audit?.reasonText).not.toBe(control?.reasonText);
  });

  it("marks what the prover decided, and only that", () => {
    const rows = invariantRows(passport.coverage);
    const proved = rows.filter((row) => row.proved);
    expect(proved.map((row) => row.id)).toEqual([
      "effective_rights_subset_user",
      "forbidden_flow_unreachable",
    ]);
    expect(proved.every((row) => row.status === "proven")).toBe(true);
    expect(proved.every((row) => row.reason === undefined)).toBe(true);
  });

  it("gives a distinct sentence to every reason the report can carry", () => {
    // The list comes from the package, so a reason added there cannot quietly land on this screen
    // with no sentence. And the sentences must differ: two reasons reading the same would be the
    // same mistake as showing a status with no reason at all.
    const seen = new Map<string, string>();
    for (const reason of INVARIANT_REASONS) {
      const rows = invariantRows({
        ...passport.coverage,
        invariants: {
          ...passport.coverage.invariants,
          invariants: [
            {
              id: "approval_matches_action",
              domainIds: ["16"],
              method: "declaration",
              status: "unknown",
              reason,
              checked: 0,
            },
          ],
        },
      });
      const text = rows[0]?.reasonText ?? "";
      expect(text, reason).not.toContain("no reason recorded");
      expect(text.length, reason).toBeGreaterThan(10);
      expect(seen.has(text), `${reason} reads the same as ${seen.get(text) ?? ""}`).toBe(false);
      seen.set(text, reason);
    }
    expect(seen.size).toBe(INVARIANT_REASONS.length);
  });
});

describe("the documents inside", () => {
  it("names what is carried and what is not, with the reason it is not", () => {
    const rows = nestedRows(passport);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toMatchObject({ label: "Signed tool manifest", present: true });
    expect(rows[1]).toMatchObject({ label: "Signed audit checkpoint", present: true });
    expect(rows[1]?.detail).toContain("42");
    // No signed register of policy versions exists in this deployment, and the row says why.
    expect(rows[2]).toMatchObject({ present: false });
    expect(rows[2]?.detail).toContain("no signed register");
  });

  it("says which attestations could ever have a document behind them", () => {
    const rows = attestationRows(passport);
    const byKey = new Map(rows.map((row) => [row.key, row.backable]));
    expect(byKey.get("toolManifest")).toBe(true);
    expect(byKey.get("auditIntegrity")).toBe(true);
    // The producer's word by design: the verifier demands nothing for these two, so a screen that
    // presented them like the other two would overstate the document.
    expect(byKey.get("identityIntegrity")).toBe(false);
    expect(byKey.get("resourceResilience")).toBe(false);
    expect(byKey.has("controlPlaneIntegrity")).toBe(false);
  });

  it("reads the backing rule from the verifier, so it cannot drift from it", () => {
    // A passport that records every key, so each one's flag is actually exercised: the live
    // composition never records `controlPlaneIntegrity`, which would otherwise leave that half of
    // the rule untested and a hand-copied list free to go stale.
    const everyKey: PassportV2 = {
      ...passport,
      attestations: {
        toolManifest: { bound: true, verified: true },
        auditIntegrity: { bound: true, verified: true },
        controlPlaneIntegrity: { bound: true, verified: true },
        identityIntegrity: { bound: true, verified: true },
        resourceResilience: { bound: true, verified: true },
      },
    };
    const byKey = new Map(attestationRows(everyKey).map((row) => [row.key, row.backable]));
    expect([...byKey.keys()].filter((key) => byKey.get(key) === true).sort()).toEqual(
      Object.keys(ATTESTATION_BACKING).sort(),
    );
    expect([...byKey.keys()].filter((key) => byKey.get(key) === false).sort()).toEqual(
      [...CLAIMED_ATTESTATIONS].sort(),
    );
  });
});

describe("the rows themselves", () => {
  it("are frozen and derived the same way every time", () => {
    const first = JSON.stringify([
      verifyLines(passport, report),
      claimRows(passport, report),
      coverageView(passport.coverage),
      invariantRows(passport.coverage),
      nestedRows(passport),
      attestationRows(passport),
    ]);
    expect(Object.isFrozen(coverageView(passport.coverage))).toBe(true);
    expect(Object.isFrozen(invariantRows(passport.coverage))).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(
        JSON.stringify([
          verifyLines(passport, report),
          claimRows(passport, report),
          coverageView(passport.coverage),
          invariantRows(passport.coverage),
          nestedRows(passport),
          attestationRows(passport),
        ]),
      ).toBe(first);
    }
  });

  it("carry no key material and no policy text", () => {
    const serialised = JSON.stringify([
      verifyLines(passport, report),
      claimRows(passport, report),
      coverageView(passport.coverage),
      invariantRows(passport.coverage),
      nestedRows(passport),
      attestationRows(passport),
    ]);
    // The signature bytes, the policy source and the requirement never belong in a row.
    expect(serialised).not.toContain(passport.signature?.value ?? "@@");
    expect(serialised).not.toContain("permit(");
    expect(serialised).not.toContain(SAMPLE_REQUIREMENT);
    // A key id is a hash of a public key and is meant to be compared, so it is allowed; the key
    // material itself is not in the document at all.
    expect(serialised).not.toContain("BEGIN");
  });

  it("knows the registry this build speaks about", () => {
    expect(passport.coverage.registryId).toBe(REGISTRY_ID);
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
