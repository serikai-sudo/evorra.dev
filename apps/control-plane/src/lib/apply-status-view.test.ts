import { describe, expect, it } from "vitest";

import {
  HANDOFF_COPY,
  INVALID_BODY,
  INVITATION_NOTE,
  NOT_APPROVED_BODY,
  PANEL_COPY,
  PROVISIONING_LEAD,
  PROVISIONING_TAIL,
  progressSteps,
  READY_TAIL,
  SIGNED_LINK_NOTE,
  STATUS_BADGE,
  STATUS_HEADING,
  STEP_STATUS_LABEL,
  statusLinkFor,
  statusPath,
  statusView,
  UNAVAILABLE_BODY,
  UNDER_REVIEW_BODY,
  type StatusRow,
  type StatusView,
} from "./apply-status-view";

/**
 * What the status page says, as a function of the row.
 *
 * The mapping is pinned exhaustively: every state the register knows, against every outcome and
 * against a workspace being there or not. A combination the register's CHECKs forbid is `invalid`,
 * never a guess, so a row the database should not have held cannot make the page say "approved".
 */

const APP = "app_7Fk3Rb9xQ2m0Td5Lp8Wq1A";
const DECIDED = new Date("2026-12-17T22:14:00.000Z");
const TOKEN = "eyJhcHBsaWNhdGlvbklkIjoiYXBwIn0.c2lnbmF0dXJl";

function row(overrides: Partial<StatusRow> = {}): StatusRow {
  return {
    id: APP,
    state: "collecting",
    decisionOutcome: null,
    provisionedWorkspaceId: null,
    requestedWorkspaceSlug: "acme-bank",
    orgLegalName: "Acme Bank JSC",
    createdAt: new Date("2026-12-17T21:00:00.000Z"),
    decidedAt: null,
    ...overrides,
  };
}

const STATES = ["submitted", "collecting", "decided", "provisioned", "archived", "unknown"];
const OUTCOMES = [
  null,
  "auto_approve",
  "manual_approve",
  "auto_decline",
  "manual_decline",
  "maybe",
];

function expected(state: string, outcome: string | null, provisioned: boolean): string {
  switch (state) {
    case "submitted":
    case "collecting":
      return "under_review";
    case "decided":
      if (outcome === "auto_decline" || outcome === "manual_decline") return "not_approved";
      if (outcome === "auto_approve" || outcome === "manual_approve") {
        return provisioned ? "invalid" : "approved_provisioning";
      }
      return "invalid";
    case "provisioned":
      return (outcome === "auto_approve" || outcome === "manual_approve") && provisioned
        ? "approved_ready"
        : "invalid";
    case "archived":
      return "closed";
    default:
      return "invalid";
  }
}

describe("statusView", () => {
  it("maps every state, outcome and workspace presence to exactly one status", () => {
    let count = 0;
    for (const state of STATES) {
      for (const decisionOutcome of OUTCOMES) {
        for (const provisioned of [false, true]) {
          const view = statusView(
            row({
              state,
              decisionOutcome,
              provisionedWorkspaceId: provisioned ? "acme-bank" : null,
              decidedAt: decisionOutcome === null ? null : DECIDED,
            }),
          );
          expect(view.kind, `${state}/${String(decisionOutcome)}/${String(provisioned)}`).toBe(
            expected(state, decisionOutcome, provisioned),
          );
          count += 1;
        }
      }
    }
    expect(count).toBe(72);
  });

  it("answers invalid for no row at all", () => {
    expect(statusView(undefined)).toEqual({ kind: "invalid" });
  });

  it("names who decided from the outcome", () => {
    const byPolicy = statusView(
      row({ state: "decided", decisionOutcome: "auto_approve", decidedAt: DECIDED }),
    );
    const byReviewer = statusView(
      row({ state: "decided", decisionOutcome: "manual_decline", decidedAt: DECIDED }),
    );
    expect(byPolicy).toMatchObject({ kind: "approved_provisioning", by: "policy" });
    expect(byReviewer).toMatchObject({ kind: "not_approved", by: "reviewer" });
  });

  it("carries the provisioned workspace on a ready status, and the requested slug before it", () => {
    expect(
      statusView(
        row({
          state: "provisioned",
          decisionOutcome: "manual_approve",
          provisionedWorkspaceId: "acme",
          requestedWorkspaceSlug: "acme-bank",
          decidedAt: DECIDED,
        }),
      ),
    ).toEqual({
      kind: "approved_ready",
      by: "reviewer",
      slug: "acme",
      organization: "Acme Bank JSC",
      reference: APP,
      decidedAt: "2026-12-17T22:14:00.000Z",
    });
    expect(
      statusView(row({ state: "decided", decisionOutcome: "auto_approve", decidedAt: DECIDED })),
    ).toMatchObject({ kind: "approved_provisioning", slug: "acme-bank" });
  });

  it("refuses a decided row without a decision instant", () => {
    for (const decidedAt of [null, new Date(Number.NaN)]) {
      expect(
        statusView(row({ state: "decided", decisionOutcome: "auto_decline", decidedAt })).kind,
      ).toBe("invalid");
    }
  });

  it("does not read an outcome through the prototype", () => {
    for (const decisionOutcome of ["toString", "__proto__", "constructor"]) {
      expect(statusView(row({ state: "decided", decisionOutcome, decidedAt: DECIDED })).kind).toBe(
        "invalid",
      );
    }
  });

  it("answers frozen views, the same for the same row", () => {
    const first = statusView(row());
    expect(Object.isFrozen(first)).toBe(true);
    expect(statusView(row())).toEqual(first);
  });
});

describe("progressSteps", () => {
  const view = (overrides: Partial<StatusRow>): StatusView => statusView(row(overrides));

  it("walks the four steps in pipeline order", () => {
    const under = progressSteps(view({}));
    expect(under.map((step) => step.title)).toEqual([
      "Received",
      "Screened",
      "Approved",
      "Workspace live",
    ]);
    expect(under.map((step) => step.status)).toEqual(["done", "current", "pending", "pending"]);
  });

  it("marks where each status stands", () => {
    const status = (overrides: Partial<StatusRow>) =>
      progressSteps(view(overrides)).map((step) => step.status);
    expect(
      status({ state: "decided", decisionOutcome: "auto_approve", decidedAt: DECIDED }),
    ).toEqual(["done", "done", "done", "current"]);
    expect(
      status({
        state: "provisioned",
        decisionOutcome: "auto_approve",
        provisionedWorkspaceId: "acme-bank",
        decidedAt: DECIDED,
      }),
    ).toEqual(["done", "done", "done", "current"]);
    expect(
      status({ state: "decided", decisionOutcome: "auto_decline", decidedAt: DECIDED }),
    ).toEqual(["done", "done", "refused", "pending"]);
  });

  it("says who approved or refused in the step itself", () => {
    const approved = (decisionOutcome: string) =>
      progressSteps(view({ state: "decided", decisionOutcome, decidedAt: DECIDED }))[2]?.body;
    expect(approved("auto_approve")).toBe("The policy cleared every signal.");
    expect(approved("manual_approve")).toBe("A reviewer approved it.");
    expect(approved("auto_decline")).toBe("A sanctions screening stopped it.");
    expect(approved("manual_decline")).toBe("A reviewer did not approve it.");
  });

  it("draws no progress for a page that opened no application", () => {
    for (const kind of ["invalid", "closed", "unavailable"] as const) {
      expect(progressSteps({ kind })).toEqual([]);
    }
  });
});

describe("statusLinkFor", () => {
  it("puts a trusted origin in front of the path", () => {
    for (const origin of [
      "https://evorra.bank.kz",
      "https://console.example:8443",
      "http://127.0.0.1:3000",
      "http://localhost:3000",
    ]) {
      expect(statusLinkFor(origin, TOKEN)).toBe(`${origin}/apply/status/${TOKEN}`);
    }
  });

  it("keeps the path alone when the origin is not one to trust", () => {
    for (const origin of [
      "http://evorra.bank.kz",
      "https://evil.example/path",
      "https://user:pw@evorra.bank.kz",
      "javascript:alert(1)",
      "https://",
      "",
      undefined,
      42,
    ]) {
      expect(statusLinkFor(origin, TOKEN)).toBe(statusPath(TOKEN));
    }
  });

  it("makes no link of a token that is not an envelope", () => {
    for (const token of ["", "nodot", "a.b.c", "a b.c", "a/b.c", "x".repeat(2000), undefined, 1]) {
      expect(statusLinkFor("https://evorra.bank.kz", token)).toBeUndefined();
    }
  });
});

describe("the copy", () => {
  const sentences = [
    ...Object.values(STATUS_HEADING),
    ...Object.values(STATUS_BADGE).map((badge) => badge.label),
    ...Object.values(PROVISIONING_LEAD),
    ...Object.values(NOT_APPROVED_BODY),
    ...Object.values(STEP_STATUS_LABEL),
    ...Object.values(PANEL_COPY),
    ...Object.values(HANDOFF_COPY),
    UNDER_REVIEW_BODY,
    PROVISIONING_TAIL,
    READY_TAIL,
    INVITATION_NOTE,
    INVALID_BODY,
    UNAVAILABLE_BODY,
    SIGNED_LINK_NOTE,
  ];

  it("has a heading for every status and a badge for every live one", () => {
    expect(Object.keys(STATUS_HEADING).sort()).toEqual(
      [
        "approved_provisioning",
        "approved_ready",
        "closed",
        "invalid",
        "not_approved",
        "under_review",
        "unavailable",
      ].sort(),
    );
    expect(STATUS_HEADING.closed).toBe(STATUS_HEADING.invalid);
    expect(Object.keys(STATUS_BADGE).sort()).toEqual(
      ["approved_provisioning", "approved_ready", "not_approved", "under_review"].sort(),
    );
  });

  it("names no applicant, no reference and no workspace: those come from the row", () => {
    for (const sentence of sentences) {
      expect(sentence).not.toMatch(/app_|@|acme|\d{12}/iu);
    }
  });

  it("does not claim a reviewer is looking at an application nobody screened yet", () => {
    expect(UNDER_REVIEW_BODY).not.toMatch(/did not clear/u);
    expect(NOT_APPROVED_BODY.reviewer).not.toMatch(/sanction/iu);
  });

  it("is written without a long dash", () => {
    for (const sentence of sentences) {
      expect(sentence).not.toContain("\u2014");
    }
  });

  it("is frozen", () => {
    for (const table of [
      STATUS_HEADING,
      STATUS_BADGE,
      PROVISIONING_LEAD,
      NOT_APPROVED_BODY,
      PANEL_COPY,
      HANDOFF_COPY,
      STEP_STATUS_LABEL,
    ]) {
      expect(Object.isFrozen(table)).toBe(true);
    }
  });
});
