import type {
  AuditEvent as FactoryAuditEvent,
  AuditSink as FactoryAuditSink,
} from "@mcpshield/server-factory";
import { describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import {
  OPERATOR_SUBJECT,
  PLATFORM_ADMISSION_PRINCIPAL,
  PLATFORM_SUBJECT,
  prepareEvent,
  storedPayload,
  tenantActorSubject,
} from "./event";
import { computeEventHash, genesisHash } from "./hash";
import { buildOperatorEvent, operatorRequestId, recordOperatorAction } from "./operator-events";
import { buildChain } from "./test-chain";
import type {
  AuditEvent,
  AuditRecord,
  AuditSink,
  OperatorEvent,
  OperatorEventKind,
  TenantEventKind,
} from "./types";
import { checkChainSegment, type ChainRow } from "./verify";

/** Mutual assignability, as in `types.test.ts`: a drift is a type error, not a failing test. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

/**
 * The agent-facing port must not learn about operator events. `AuditEvent` and `AuditSink` still
 * mirror @mcpshield/server-factory exactly, and the operator variants live in `OperatorEvent`,
 * which the union `AuditRecord` joins for the writer alone.
 */
const agentEventStillMirrors: Same<AuditEvent, FactoryAuditEvent> = true;
const agentSinkStillMirrors: Same<AuditSink, FactoryAuditSink> = true;

const SUB = "aigerim@bank.example";
const FIXED = Date.UTC(2026, 10, 28, 9, 15, 0);

type ActionInput = {
  readonly kind: string;
  readonly operatorSub: unknown;
  readonly outcome: string;
  readonly versionNumber?: number;
  readonly irHash?: string;
  readonly now?: () => number;
};

function operatorEvent(overrides: Partial<ActionInput> = {}) {
  return buildOperatorEvent({
    kind: "policy_approved",
    operatorSub: SUB,
    outcome: "success",
    versionNumber: 7,
    irHash: "a".repeat(32),
    now: () => FIXED,
    ...overrides,
  });
}

describe("operator events: the agent port is untouched", () => {
  it("keeps AuditEvent and AuditSink identical to the factory's", () => {
    expect([agentEventStillMirrors, agentSinkStillMirrors]).toEqual([true, true]);
    // An operator event is assignable to the union and not to the agent type.
    const record: AuditRecord = operatorEvent();
    expect(record.kind).toBe("policy_approved");
  });
});

describe("operator events: shape", () => {
  it("builds a record with an op- request id and no tool", () => {
    const event = operatorEvent();
    expect(event.requestId).toMatch(
      /^op-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );
    expect({ ...event, requestId: "<op-id>" }).toEqual({
      kind: "policy_approved",
      requestId: "<op-id>",
      operatorSub: SUB,
      outcome: "success",
      versionNumber: 7,
      irHash: "a".repeat(32),
      timestamp: new Date(FIXED),
    });
    expect(Object.hasOwn(event, "toolName")).toBe(false);
    expect(operatorRequestId()).not.toBe(operatorRequestId());
  });

  it("canonicalizes and hashes like any other event, with a null tool column", () => {
    const prepared = prepareEvent(operatorEvent());
    expect(prepared.columns.toolName).toBeNull();
    expect(prepared.columns.eventType).toBe("policy_approved");
    expect(prepared.columns.requestId.startsWith("op-")).toBe(true);
    // The payload is the event with the instant in ISO form, exactly as for an agent event.
    expect(JSON.parse(prepared.canonical)).toEqual({
      irHash: "a".repeat(32),
      kind: "policy_approved",
      operatorSub: SUB,
      outcome: "success",
      requestId: prepared.columns.requestId,
      timestamp: new Date(FIXED).toISOString(),
      versionNumber: 7,
    });
    const stored = storedPayload(prepared, new Date(FIXED + 5));
    expect(computeEventHash(genesisHash(), stored.payload)).toHaveLength(32);
  });

  it.each(["policy_proposed", "policy_approved", "policy_deployed"] as const)(
    "accepts the %s kind, which names the version it concerns",
    (kind) => {
      const prepared = prepareEvent(operatorEvent({ kind }));
      expect(prepared.columns.eventType).toBe(kind);
    },
  );

  it("accepts the operator_login kind, which names no version", () => {
    const prepared = prepareEvent(
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: SUB,
        outcome: "success",
        now: () => FIXED,
      }),
    );
    expect(prepared.columns.eventType).toBe("operator_login");
  });

  it("omits the optional fields when the action names none", () => {
    // A login names no version and no policy, so those fields are simply not passed.
    const login = buildOperatorEvent({
      kind: "operator_login",
      operatorSub: SUB,
      outcome: "invalid_totp",
      now: () => FIXED,
    });
    expect(Object.keys(login).sort()).toEqual([
      "kind",
      "operatorSub",
      "outcome",
      "requestId",
      "timestamp",
    ]);
    expect(prepareEvent(login).columns.toolName).toBeNull();
  });
});

describe("operator events: refusals", () => {
  it.each([
    ["an unknown kind", { kind: "policy_deleted" }],
    ["an unknown outcome", { outcome: "maybe" }],
    ["an empty subject", { operatorSub: "" }],
    ["a subject that is not a string", { operatorSub: 42 }],
  ])("refuses %s", (_label, overrides) => {
    expect(() => operatorEvent(overrides as never)).toThrow("invalid_event");
  });

  it("refuses an unusable or throwing clock", () => {
    for (const now of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
      expect(() => operatorEvent({ now: () => now }), String(now)).toThrow("invalid_event");
    }
    expect(() =>
      operatorEvent({
        now: () => {
          throw new Error("no clock");
        },
      }),
    ).toThrow("invalid_event");
  });

  it("refuses free text where a closed set is expected", () => {
    // There is no field for prose: `outcome` is the only thing an operator record says about how
    // an attempt ended, and the schema refuses anything outside the set.
    expect(() => prepareEvent({ ...operatorEvent(), detail: "wrong password byte 3" })).toThrow(
      "invalid_event",
    );
    expect(() => prepareEvent({ ...operatorEvent(), toolName: "credit-dossier-read" })).toThrow(
      "invalid_event",
    );
    expect(() => prepareEvent({ ...operatorEvent(), requestId: "not-an-op-id" })).toThrow(
      "invalid_event",
    );
    expect(() => prepareEvent({ ...operatorEvent(), irHash: "ZZ" })).toThrow("invalid_event");
  });
});

describe("operator events: in the chain beside agent events", () => {
  it("links into one chain with agent events, in the order they happened", () => {
    const agent: AuditEvent = {
      kind: "authorize",
      requestId: "11111111-2222-4333-8444-555555555555",
      toolName: "credit-dossier-read",
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: "credit-bot",
      timestamp: new Date(FIXED + 1_000),
    };
    const mixed: readonly AuditRecord[] = [
      operatorEvent({ kind: "policy_proposed", versionNumber: 7 }),
      operatorEvent({ kind: "policy_approved", versionNumber: 7 }),
      agent,
      operatorEvent({ kind: "policy_deployed", versionNumber: 7, now: () => FIXED + 2_000 }),
    ];

    // Build the chain exactly as the writer would, then verify it with the production checker.
    const rows: ChainRow[] = [];
    let prevHash = genesisHash();
    let sequenceNumber = 0n;
    for (const record of mixed) {
      const prepared = prepareEvent(record);
      const recordedAt = new Date(prepared.columns.occurredAt.getTime() + 1);
      const stored = storedPayload(prepared, recordedAt);
      const hash = computeEventHash(prevHash, stored.payload);
      sequenceNumber += 1n;
      rows.push({
        sequenceNumber,
        requestId: prepared.columns.requestId,
        eventType: prepared.columns.eventType,
        toolName: prepared.columns.toolName,
        occurredAt: prepared.columns.occurredAt,
        recordedAt,
        payload: JSON.parse(stored.canonical) as unknown,
        prevHash,
        hash,
      });
      prevHash = hash;
    }

    const segment = checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() });
    expect(segment.hardBreak).toBeUndefined();
    expect(segment.checked).toBe(4);
    // Three operator rows carry no tool; the agent row does.
    expect(rows.map((row) => row.toolName)).toEqual([null, null, "credit-dossier-read", null]);
  });

  it("catches a tool name added to an operator row after the fact", () => {
    const prepared = prepareEvent(operatorEvent());
    const recordedAt = new Date(FIXED + 1);
    const stored = storedPayload(prepared, recordedAt);
    const hash = computeEventHash(genesisHash(), stored.payload);
    const tampered: ChainRow = {
      sequenceNumber: 1n,
      requestId: prepared.columns.requestId,
      eventType: prepared.columns.eventType,
      // Someone fills in the column that the payload says is absent.
      toolName: "credit-dossier-read",
      occurredAt: prepared.columns.occurredAt,
      recordedAt,
      payload: JSON.parse(stored.canonical) as unknown,
      prevHash: genesisHash(),
      hash,
    };
    const segment = checkChainSegment([tampered], { nextSequence: 1n, prevHash: genesisHash() });
    expect(segment.hardBreak?.reason).toBe("column_mismatch");
  });
});

describe("account events: who may sign in at all", () => {
  const ADMIN = "director@bank.example";
  const MEMBER = "newcomer@bank.example";

  function invited(overrides: Record<string, unknown> = {}): OperatorEvent {
    return buildOperatorEvent({
      kind: "operator_invited",
      operatorSub: ADMIN,
      subjectSub: MEMBER,
      roles: ["operator"],
      outcome: "success",
      now: () => FIXED,
      ...overrides,
    });
  }

  it("builds each kind with exactly the fields its shape declares", () => {
    const withRoles = ["kind", "operatorSub", "outcome", "requestId", "roles", "subjectSub"];
    expect(Object.keys(invited()).sort()).toEqual([...withRoles, "timestamp"].sort());
    expect(Object.keys(invited({ kind: "operator_activated" })).sort()).toEqual(
      [...withRoles, "timestamp"].sort(),
    );
    const changed = invited({
      kind: "role_changed",
      roles: undefined,
      fromRoles: ["reviewer"],
      toRoles: ["operator"],
    });
    expect(Object.keys(changed).sort()).toEqual(
      [
        "fromRoles",
        "kind",
        "operatorSub",
        "outcome",
        "requestId",
        "subjectSub",
        "timestamp",
        "toRoles",
      ].sort(),
    );
    const deactivated = invited({ kind: "operator_deactivated", roles: undefined });
    expect(Object.keys(deactivated).sort()).toEqual(
      ["kind", "operatorSub", "outcome", "requestId", "subjectSub", "timestamp"].sort(),
    );
  });

  it("canonicalizes with a null tool column, naming actor and subject", () => {
    const prepared = prepareEvent(invited());
    expect(prepared.columns.toolName).toBeNull();
    expect(prepared.columns.eventType).toBe("operator_invited");
    expect(JSON.parse(prepared.canonical)).toEqual({
      kind: "operator_invited",
      operatorSub: ADMIN,
      outcome: "success",
      requestId: prepared.columns.requestId,
      roles: ["operator"],
      subjectSub: MEMBER,
      timestamp: new Date(FIXED).toISOString(),
    });
    const stored = storedPayload(prepared, new Date(FIXED + 5));
    expect(computeEventHash(genesisHash(), stored.payload)).toHaveLength(32);
  });

  it("records a self-activation, where the actor is the subject", () => {
    // The invitee activates their own account from the one-time link, so both names are theirs.
    const prepared = prepareEvent(
      invited({ kind: "operator_activated", operatorSub: MEMBER, roles: ["reviewer"] }),
    );
    expect(prepared.columns.eventType).toBe("operator_activated");
    expect(prepared.columns.toolName).toBeNull();
  });

  it("keeps both sides of a role change, so a demotion is not read as a promotion", () => {
    const changed = invited({
      kind: "role_changed",
      roles: undefined,
      fromRoles: ["reviewer"],
      toRoles: ["operator"],
    });
    expect(JSON.parse(prepareEvent(changed).canonical)).toMatchObject({
      fromRoles: ["reviewer"],
      toRoles: ["operator"],
    });
  });

  // Structure is `buildOperatorEvent`'s job: a field belonging to another kind is refused rather
  // than dropped, because a caller that passed one believes it was recorded.
  it.each([
    ["no subject at all", { subjectSub: undefined }],
    ["an empty subject", { subjectSub: "" }],
    ["a subject that is not a string", { subjectSub: 42 }],
    ["no roles on an invitation", { roles: undefined }],
    ["an unknown role", { roles: ["superuser"] }],
    ["a duplicate role", { roles: ["operator", "operator"] }],
    ["an empty role list", { roles: [] }],
    ["four roles", { roles: ["reviewer", "operator", "admin", "reviewer"] }],
    ["roles that are not an array", { roles: "operator" }],
    ["a policy version on an account action", { versionNumber: 7, irHash: "a".repeat(32) }],
    [
      "a role change where only one side is named",
      { kind: "role_changed", roles: undefined, fromRoles: ["reviewer"] },
    ],
    [
      "a role change that also names a flat role list",
      { kind: "role_changed", fromRoles: ["reviewer"], toRoles: ["operator"] },
    ],
    ["a deactivation that names roles", { kind: "operator_deactivated" }],
  ])("refuses %s", (_label, overrides) => {
    expect(() => invited(overrides)).toThrow("invalid_event");
  });

  it("refuses an account field on a login or a policy action", () => {
    expect(() =>
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: ADMIN,
        subjectSub: MEMBER,
        outcome: "success",
        now: () => FIXED,
      }),
    ).toThrow("invalid_event");
    expect(() => operatorEvent({ subjectSub: MEMBER } as never)).toThrow("invalid_event");
  });

  // Form is the schema's job: the subject is spelled the one way the whole system spells an
  // identity, because the trail is read by matching those strings against each other.
  it.each([
    ["an uppercase subject", "Newcomer@bank.example"],
    ["a decomposed subject", "café@bank.example"],
    ["a bidi override in the subject", "new‮comer@bank.example"],
    ["a zero-width space in the subject", "new​comer@bank.example"],
    ["something that is not an address", "newcomer"],
  ])("refuses %s", (_label, subjectSub) => {
    // It passes the structural check and is stopped by the schema, like `operatorSub`.
    expect(() => prepareEvent(invited({ subjectSub }))).toThrow("invalid_event");
  });

  it("accepts the canonical spelling of an accented subject", () => {
    const composed = "café@bank.example";
    expect(prepareEvent(invited({ subjectSub: composed })).columns.eventType).toBe(
      "operator_invited",
    );
  });

  it("has no field for the invitation link, the password or the seed", () => {
    for (const extra of [
      { claimToken: "7f3a9b2e" },
      { link: "https://acme.evorra.app/claim/7f3a9b2e" },
      { password: "correct horse battery staple" },
      { totpSecret: "JBSWY3DPEHPK3PXP" },
    ]) {
      expect(() => prepareEvent({ ...invited(), ...extra }), JSON.stringify(extra)).toThrow(
        "invalid_event",
      );
    }
  });

  // The writer calls `prepareEvent`, not `buildOperatorEvent`: a caller can hand-build a record
  // and pass it to `record()` directly, so the schema is what actually keeps the chain clean.
  // These go straight at it, with no help from the builder's own checks.
  it.each([
    ["an empty role list", { roles: [] }],
    ["four roles", { roles: ["reviewer", "operator", "admin", "reviewer"] }],
    ["a duplicate role", { roles: ["operator", "operator"] }],
    ["an unknown role", { roles: ["superuser"] }],
    ["roles that are not an array", { roles: "operator" }],
    ["no subject", { subjectSub: undefined }],
    ["a subject that is not a string", { subjectSub: 42 }],
  ])("refuses %s even when the builder is bypassed", (_label, overrides) => {
    expect(() => prepareEvent({ ...invited(), ...overrides })).toThrow("invalid_event");
  });

  it("refuses a hand-built role change or deactivation of the wrong shape", () => {
    const base = {
      ...invited({
        kind: "role_changed",
        roles: undefined,
        fromRoles: ["reviewer"],
        toRoles: ["operator"],
      }),
    };
    // One side only.
    expect(() => prepareEvent({ ...base, toRoles: undefined })).toThrow("invalid_event");
    // A flat role list alongside the two sides.
    expect(() => prepareEvent({ ...base, roles: ["operator"] })).toThrow("invalid_event");
    // A deactivation carries no roles at all.
    const closed = invited({ kind: "operator_deactivated", roles: undefined });
    expect(() => prepareEvent({ ...closed, roles: ["operator"] })).toThrow("invalid_event");
    // And the well-formed originals still pass, so the refusals above are about the defect.
    expect(prepareEvent(base).columns.eventType).toBe("role_changed");
    expect(prepareEvent(closed).columns.eventType).toBe("operator_deactivated");
  });

  it("links into the one chain beside policy and agent records", () => {
    const agent: AuditEvent = {
      kind: "authorize",
      requestId: "11111111-2222-4333-8444-555555555555",
      toolName: "credit-dossier-read",
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: "credit-bot",
      timestamp: new Date(FIXED + 3_000),
    };
    const at = (offset: number) => () => FIXED + offset;
    const mixed: readonly AuditRecord[] = [
      operatorEvent({ kind: "policy_proposed", versionNumber: 7, now: at(1_000) }),
      invited({ now: at(2_000) }),
      agent,
      invited({ kind: "operator_activated", operatorSub: MEMBER, now: at(4_000) }),
      invited({
        kind: "role_changed",
        roles: undefined,
        fromRoles: ["operator"],
        toRoles: ["reviewer"],
        now: at(5_000),
      }),
      invited({ kind: "operator_deactivated", roles: undefined, now: at(6_000) }),
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: ADMIN,
        outcome: "success",
        now: at(7_000),
      }),
    ];

    const rows = buildChain(mixed);
    const segment = checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() });
    expect(segment.hardBreak).toBeUndefined();
    expect(segment.checked).toBe(7);
    expect(rows.map((row) => row.eventType)).toEqual([
      "policy_proposed",
      "operator_invited",
      "authorize",
      "operator_activated",
      "role_changed",
      "operator_deactivated",
      "operator_login",
    ]);
    // Only the agent row names a tool; the six operator rows carry NULL, as the CHECK of
    // migration 0007 requires of them.
    expect(rows.filter((row) => row.toolName === null)).toHaveLength(6);
  });
});

describe("tenant events: a workspace provisioned from an application", () => {
  const ADMIN = "director@bank.example";
  const APPLICATION = "app_AAAAAAAAAAAAAAAAAAAAAA";
  const WORKSPACE = "kaspi-bank";

  function provisioned(overrides: Record<string, unknown> = {}): OperatorEvent {
    return buildOperatorEvent({
      kind: "tenant_provisioned",
      operatorSub: ADMIN,
      outcome: "success",
      applicationId: APPLICATION,
      workspaceId: WORKSPACE,
      now: () => FIXED,
      ...overrides,
    });
  }

  it("builds the record with exactly seven fields and no subject", () => {
    expect(Object.keys(provisioned()).sort()).toEqual(
      [
        "applicationId",
        "kind",
        "operatorSub",
        "outcome",
        "requestId",
        "timestamp",
        "workspaceId",
      ].sort(),
    );
  });

  it("canonicalizes with a null tool column, naming the application and the workspace", () => {
    const prepared = prepareEvent(provisioned());
    expect(prepared.columns.toolName).toBeNull();
    expect(prepared.columns.eventType).toBe("tenant_provisioned");
    expect(JSON.parse(prepared.canonical)).toEqual({
      kind: "tenant_provisioned",
      operatorSub: ADMIN,
      outcome: "success",
      requestId: prepared.columns.requestId,
      applicationId: APPLICATION,
      workspaceId: WORKSPACE,
      timestamp: new Date(FIXED).toISOString(),
    });
  });

  it("refuses a person or a policy named on a tenant record", () => {
    for (const extra of [
      { subjectSub: "someone@bank.example" },
      { roles: ["admin"] },
      { fromRoles: ["reviewer"], toRoles: ["admin"] },
      { versionNumber: 1, irHash: "a".repeat(32) },
    ]) {
      expect(() => provisioned(extra)).toThrow(AuditError);
    }
    expect(() => provisioned({ applicationId: undefined })).toThrow(AuditError);
    expect(() => provisioned({ workspaceId: undefined })).toThrow(AuditError);
  });

  it("refuses a tenant field on every other kind", () => {
    const tenant = { applicationId: APPLICATION, workspaceId: WORKSPACE };
    expect(() =>
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: ADMIN,
        outcome: "success",
        ...tenant,
      }),
    ).toThrow(AuditError);
    expect(() =>
      buildOperatorEvent({
        kind: "policy_approved",
        operatorSub: ADMIN,
        outcome: "success",
        versionNumber: 7,
        irHash: "a".repeat(32),
        ...tenant,
      }),
    ).toThrow(AuditError);
    expect(() =>
      buildOperatorEvent({
        kind: "operator_deactivated",
        operatorSub: ADMIN,
        subjectSub: "newcomer@bank.example",
        outcome: "success",
        applicationId: APPLICATION,
      }),
    ).toThrow(AuditError);
  });

  it("refuses an application id or a workspace slug of the wrong form", () => {
    for (const applicationId of [
      "app_short",
      "APP_AAAAAAAAAAAAAAAAAAAAAA",
      "app_AAAAAAAAAAAAAAAAAAAAA!",
      `app_${"A".repeat(23)}`,
    ]) {
      expect(() => prepareEvent(provisioned({ applicationId }))).toThrow(AuditError);
    }
    for (const workspaceId of [
      "",
      "Kaspi",
      "kaspi--bank",
      "-kaspi",
      "kaspi_bank",
      "a".repeat(64),
    ]) {
      expect(() => prepareEvent(provisioned({ workspaceId }))).toThrow(AuditError);
    }
    expect(prepareEvent(provisioned({ workspaceId: "a".repeat(63) })).columns.eventType).toBe(
      "tenant_provisioned",
    );
  });

  it("does not type a tenant record that names a subject", () => {
    const base = {
      kind: "tenant_provisioned",
      requestId: operatorRequestId(),
      operatorSub: ADMIN,
      outcome: "success",
      applicationId: APPLICATION,
      workspaceId: WORKSPACE,
      timestamp: new Date(FIXED),
    } as const;
    const typed: OperatorEvent = base;
    // @ts-expect-error a tenant record has no subject: the company it provisions has no account
    const withSubject: OperatorEvent = { ...base, subjectSub: "someone@bank.example" };
    expect(() => prepareEvent(withSubject)).toThrow(AuditError);
    expect(prepareEvent(typed).columns.toolName).toBeNull();
  });

  it("links into one chain between two logins", () => {
    const at = (offset: number) => () => FIXED + offset;
    const login = (offset: number) =>
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: ADMIN,
        outcome: "success",
        now: at(offset),
      });
    const rows = buildChain([login(1_000), provisioned({ now: at(2_000) }), login(3_000)]);
    const segment = checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() });
    expect(segment.hardBreak).toBeUndefined();
    expect(segment.checked).toBe(3);
    expect(rows.map((row) => row.eventType)).toEqual([
      "operator_login",
      "tenant_provisioned",
      "operator_login",
    ]);
    expect(rows.every((row) => row.toolName === null)).toBe(true);
  });
});

describe("recordOperatorAction", () => {
  it("builds and writes in one call, returning the record it wrote", async () => {
    const written: OperatorEvent[] = [];
    const event = await recordOperatorAction(
      {
        record: (value) => {
          written.push(value);
          return Promise.resolve();
        },
      },
      { kind: "operator_login", operatorSub: SUB, outcome: "success", now: () => FIXED },
    );
    expect(written).toEqual([event]);
    expect(event.kind).toBe("operator_login");
  });

  it("does not write at all when the record would be invalid", async () => {
    const written: OperatorEvent[] = [];
    await expect(
      recordOperatorAction(
        {
          record: (value) => {
            written.push(value);
            return Promise.resolve();
          },
        },
        { kind: "operator_login", operatorSub: "", outcome: "success" },
      ),
    ).rejects.toThrow("invalid_event");
    expect(written).toEqual([]);
  });

  it("never lets a secret reach a record", async () => {
    const written: OperatorEvent[] = [];
    await recordOperatorAction(
      {
        record: (value) => {
          written.push(value);
          return Promise.resolve();
        },
      },
      { kind: "operator_login", operatorSub: SUB, outcome: "invalid_credentials" },
    );
    const serialized = JSON.stringify(written);
    // The email identifies the action; nothing else about the operator is there.
    expect(serialized).toContain(SUB);
    for (const secret of ["password", "scrypt", "totp", "GEZDGNBV", "signature"]) {
      expect(serialized.toLowerCase()).not.toContain(secret.toLowerCase());
    }
  });
});

/**
 * What the security review of step 20a found, kept as regressions: records that were accepted
 * although they made no sense, a subject the trail could not be read against, and an agent-facing
 * port that would have accepted an operator's record.
 */
describe("findings of the step 20a review", () => {
  it("refuses a login that names a version and a policy action that names none", () => {
    // An approval of nothing, and a login that claims a version, are incoherent records, and a
    // reader of the trail cannot tell an incoherent record from a true one.
    for (const bad of [
      { kind: "operator_login", operatorSub: SUB, outcome: "success", versionNumber: 7 },
      { kind: "operator_login", operatorSub: SUB, outcome: "success", irHash: "a".repeat(32) },
      { kind: "policy_approved", operatorSub: SUB, outcome: "success" },
      { kind: "policy_approved", operatorSub: SUB, outcome: "success", versionNumber: 7 },
      { kind: "policy_proposed", operatorSub: SUB, outcome: "success", irHash: "a".repeat(32) },
    ]) {
      expect(() => buildOperatorEvent({ ...bad, now: () => FIXED }), JSON.stringify(bad)).toThrow(
        AuditError,
      );
    }
  });

  it.each([
    ["an uppercase variant", "Aigerim@bank.example"],
    ["a decomposed spelling", "cafe\u0301@bank.example"],
    ["a bidi override", "aigerim\u202e@bank.example"],
    ["a zero-width space", "aigerim\u200b@bank.example"],
    ["no domain dot", "aigerim@bank"],
    ["4096 characters", `${"a".repeat(4_080)}@bank.example`],
  ])("refuses %s as the subject of a record", (_label, operatorSub) => {
    // A failed login carries an attacker-chosen subject, so this is where the trail is kept
    // readable: one spelling per identity, bounded, and free of characters that render as
    // something other than what they are.
    expect(() => prepareEvent(operatorEvent({ operatorSub }))).toThrow(AuditError);
  });

  it("accepts the canonical spelling of an accented address", () => {
    const prepared = prepareEvent(operatorEvent({ operatorSub: "caf\u00e9@bank.example" }));
    expect(prepared.columns.eventType).toBe("policy_approved");
    expect(prepared.columns.toolName).toBeNull();
  });
});

describe("the platform principal: a tenant's provisioner and nothing else", () => {
  const APPLICATION = "app_AAAAAAAAAAAAAAAAAAAAAA";
  const WORKSPACE = "kaspi-bank";

  /** A record as the writer hands it to the chain, bypassing the builder: the schema is the gate. */
  function tenantRecord(operatorSub: string): Record<string, unknown> {
    return {
      kind: "tenant_provisioned",
      requestId: operatorRequestId(),
      operatorSub,
      outcome: "success",
      applicationId: APPLICATION,
      workspaceId: WORKSPACE,
      timestamp: new Date(FIXED),
    };
  }

  /**
   * Every kind a person signs, each in a shape the chain accepts from a person. Keyed by the
   * kinds themselves, so a new human kind is a type error here until it is given a case.
   */
  const HUMAN_KINDS: Readonly<
    Record<Exclude<OperatorEventKind, TenantEventKind>, Readonly<Record<string, unknown>>>
  > = {
    operator_login: {},
    policy_proposed: { versionNumber: 7, irHash: "a".repeat(32) },
    policy_approved: { versionNumber: 7, irHash: "a".repeat(32) },
    policy_deployed: { versionNumber: 7, irHash: "a".repeat(32) },
    operator_invited: { subjectSub: "joiner@bank.example", roles: ["reviewer"] },
    operator_activated: { subjectSub: "joiner@bank.example", roles: ["reviewer"] },
    role_changed: {
      subjectSub: "joiner@bank.example",
      fromRoles: ["reviewer"],
      toRoles: ["operator"],
    },
    operator_deactivated: { subjectSub: "joiner@bank.example" },
  };

  function humanRecord(
    kind: string,
    fields: Readonly<Record<string, unknown>>,
    operatorSub: string,
  ): Record<string, unknown> {
    return {
      kind,
      requestId: operatorRequestId(),
      operatorSub,
      outcome: "success",
      timestamp: new Date(FIXED),
      ...fields,
    };
  }

  it("accepts the pipeline as the actor of a provisioning, and a person too", () => {
    const pipeline = prepareEvent(tenantRecord(PLATFORM_ADMISSION_PRINCIPAL));
    expect(JSON.parse(pipeline.canonical)).toMatchObject({
      kind: "tenant_provisioned",
      operatorSub: PLATFORM_ADMISSION_PRINCIPAL,
    });
    expect(pipeline.columns.toolName).toBeNull();
    expect(() => prepareEvent(tenantRecord("director@bank.example"))).not.toThrow();
    expect(() =>
      buildOperatorEvent({
        kind: "tenant_provisioned",
        operatorSub: PLATFORM_ADMISSION_PRINCIPAL,
        outcome: "success",
        applicationId: APPLICATION,
        workspaceId: WORKSPACE,
        now: () => FIXED,
      }),
    ).not.toThrow();
  });

  it.each([
    "platform:",
    "platform:UPPER",
    "platform:with space",
    `platform:${"a".repeat(65)}`,
    "platform:ok:extra",
    `P${PLATFORM_ADMISSION_PRINCIPAL.slice(1)}`,
    "platform:-leading",
    "platform:9digit",
    `${PLATFORM_ADMISSION_PRINCIPAL}\u200b`,
    "platform:admission\u202epipeline",
    "platform-admission-pipeline",
  ])("refuses a platform principal of the wrong form on a tenant record: %j", (operatorSub) => {
    expect(() => prepareEvent(tenantRecord(operatorSub))).toThrow(AuditError);
  });

  it.each(Object.entries(HUMAN_KINDS))(
    "refuses the platform principal as the actor of %s",
    (kind, fields) => {
      // The control: the same record signed by a person is accepted, so the refusal is the actor's.
      expect(() => prepareEvent(humanRecord(kind, fields, SUB))).not.toThrow();
      expect(() => prepareEvent(humanRecord(kind, fields, PLATFORM_ADMISSION_PRINCIPAL))).toThrow(
        AuditError,
      );
    },
  );

  it("covers every human kind there is", () => {
    expect(Object.keys(HUMAN_KINDS).sort()).toEqual(
      [
        "operator_activated",
        "operator_deactivated",
        "operator_invited",
        "operator_login",
        "policy_approved",
        "policy_deployed",
        "policy_proposed",
        "role_changed",
      ].sort(),
    );
  });

  it("is a platform subject and a tenant actor, and not an operator", () => {
    expect(PLATFORM_SUBJECT.test(PLATFORM_ADMISSION_PRINCIPAL)).toBe(true);
    expect(tenantActorSubject.safeParse(PLATFORM_ADMISSION_PRINCIPAL).success).toBe(true);
    expect(OPERATOR_SUBJECT.test(PLATFORM_ADMISSION_PRINCIPAL)).toBe(false);
  });

  it("chains a pipeline provisioning between a person's logins", () => {
    const at = (offset: number) => () => FIXED + offset;
    const login = (offset: number): OperatorEvent =>
      buildOperatorEvent({
        kind: "operator_login",
        operatorSub: SUB,
        outcome: "success",
        now: at(offset),
      });
    const pipeline = buildOperatorEvent({
      kind: "tenant_provisioned",
      operatorSub: PLATFORM_ADMISSION_PRINCIPAL,
      outcome: "success",
      applicationId: APPLICATION,
      workspaceId: WORKSPACE,
      now: at(2_000),
    });
    const rows = buildChain([login(1_000), pipeline, login(3_000)]);
    const segment = checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() });
    expect(segment.hardBreak).toBeUndefined();
    expect(segment.checked).toBe(3);
  });
});
