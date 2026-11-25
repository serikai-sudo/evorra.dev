import type { Database } from "@mcpshield/db";
import type {
  AuditEvent as FactoryAuditEvent,
  AuditSink as FactoryAuditSink,
  AuthorizeDenyCode as FactoryAuthorizeDenyCode,
  UpstreamErrorCode as FactoryUpstreamErrorCode,
} from "@mcpshield/server-factory";
import { describe, expect, it } from "vitest";

import { createPostgresAuditSink } from "./postgres-sink";
import type { AuditEvent, AuditSink, AuthorizeDenyCode, UpstreamErrorCode } from "./types";

/**
 * The audit package mirrors server-factory's port instead of importing it (no runtime coupling).
 * These checks run in `tsc` (pnpm typecheck): a drift between the two definitions is a type
 * error, not just a failing test.
 */

/** Mutual assignability: neither side has a member, variant or required field the other lacks. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const eventsAreIdentical: Same<AuditEvent, FactoryAuditEvent> = true;
const sinksAreIdentical: Same<AuditSink, FactoryAuditSink> = true;
const denyCodesAreIdentical: Same<AuthorizeDenyCode, FactoryAuthorizeDenyCode> = true;
const upstreamCodesAreIdentical: Same<UpstreamErrorCode, FactoryUpstreamErrorCode> = true;

describe("contract with @mcpshield/server-factory", () => {
  it("AuditEvent, AuditSink and the event codes are identical types", () => {
    expect([
      eventsAreIdentical,
      sinksAreIdentical,
      denyCodesAreIdentical,
      upstreamCodesAreIdentical,
    ]).toEqual([true, true, true, true]);
  });

  it("the Postgres sink satisfies server-factory's AuditSink port", () => {
    // A stand-in with only `transaction`; no connection is made.
    const db = { transaction: () => Promise.resolve() } as unknown as Database;
    const sink = createPostgresAuditSink({ db }) satisfies FactoryAuditSink;
    expect(typeof sink.record).toBe("function");
  });
});
