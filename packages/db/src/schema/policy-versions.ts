import { sql } from "drizzle-orm";
import {
  unique,
  foreignKey,
  bigint,
  check,
  customType,
  jsonb,
  pgTable,
  text,
  timestamp,
} from "drizzle-orm/pg-core";

import { operatorAccounts } from "./operator-accounts";

import { workspaceColumn } from "./workspace-access";
import { operatorMemberships } from "./operator-memberships";

/** `bytea` <-> `Uint8Array`, as in `audit-events.ts` (its copy is module-private there). */
const bytea = customType<{ data: Uint8Array; driverData: Buffer }>({
  dataType: () => "bytea",
  toDriver: (value) => Buffer.from(value),
  fromDriver: (value) => new Uint8Array(value),
});

/**
 * The signed register of policy versions (domain 20). The control plane's policy list was a
 * fixture, so there was no record of which policy was ever active, who wrote it or who approved
 * it. A row here is that record, and once approved it carries an Ed25519 signature over the
 * fields a regulator needs to check it: the version, a digest of the requirement text, the IR
 * address, the compiled Cedar bundle digest, and both operators.
 *
 * `version_number` is assigned by the writer as `last + 1`, not by a sequence: a `bigserial`
 * loses values on rollback and a gap would then be indistinguishable from a deleted version —
 * the same reason `audit_events.sequence_number` is assigned in the application.
 *
 * Four-eyes is a column constraint, not only a code path: `approver_sub` may not equal
 * `author_sub`, so no amount of application error lets one person approve their own policy. The
 * approval fields move together, so "signed halfway" does not exist. Append-only by the same
 * rules and trigger as `audit_events`: an approved version is history.
 */
export const policyVersions = pgTable(
  "policy_versions",
  {
    workspaceId: workspaceColumn(),
    versionNumber: bigint("version_number", { mode: "bigint" }).notNull(),
    /** The operator's own words, as submitted; the signature covers its SHA-256. */
    requirementText: text("requirement_text").notNull(),
    /** `contentId("ir", ir)`: 32 hex digits. */
    policyIr: jsonb("policy_ir"),
    irHash: text("ir_hash").notNull(),
    /** SHA-256 over the canonical JSON of the compiled Cedar bundle: 64 hex digits. */
    bundleDigest: text("bundle_digest").notNull(),
    /** Who proposed it. No cascade: the author stays in history after being deactivated. */
    authorSub: text("author_sub")
      .notNull()
      .references(() => operatorAccounts.sub),
    /** Who approved it, once someone has. NULL while the version is merely proposed. */
    approverSub: text("approver_sub").references(() => operatorAccounts.sub),
    approvedAt: timestamp("approved_at", { withTimezone: true, mode: "date" }),
    /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
    signatureKeyId: text("signature_key_id"),
    /** The 64-byte Ed25519 signature over the canonical policy-version root. */
    signatureValue: bytea("signature_value"),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
  },
  (table) => [
    foreignKey({
      name: "policy_versions_authorSub_member_fk",
      columns: [table.workspaceId, table.authorSub],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    foreignKey({
      name: "policy_versions_approverSub_member_fk",
      columns: [table.workspaceId, table.approverSub],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    unique("policy_versions_workspace_sequence")
      .on(table.workspaceId, table.versionNumber)
      .nullsNotDistinct(),
    check("policy_versions_version_number_positive", sql`${table.versionNumber} >= 1`),
    check(
      "policy_versions_requirement_length",
      sql`length(${table.requirementText}) between 1 and 2000`,
    ),
    check("policy_versions_ir_hash_hex", sql`${table.irHash} ~ '^[0-9a-f]{32}$'`),
    check("policy_versions_bundle_digest_hex", sql`${table.bundleDigest} ~ '^[0-9a-f]{64}$'`),
    // Four eyes, enforced by the database: nobody approves their own policy.
    check(
      "policy_versions_four_eyes",
      sql`${table.approverSub} is null or ${table.approverSub} <> ${table.authorSub}`,
    ),
    // Either nothing about the approval is set, or all of it is. Half-signed does not exist.
    check(
      "policy_versions_approval_complete",
      sql`(${table.approverSub} is null and ${table.approvedAt} is null
            and ${table.signatureKeyId} is null and ${table.signatureValue} is null)
        or (${table.approverSub} is not null and ${table.approvedAt} is not null
            and ${table.signatureKeyId} is not null and ${table.signatureValue} is not null)`,
    ),
    check(
      "policy_versions_signature_value_length",
      sql`${table.signatureValue} is null or octet_length(${table.signatureValue}) = 64`,
    ),
    check(
      "policy_versions_key_id_hex",
      sql`${table.signatureKeyId} is null or ${table.signatureKeyId} ~ '^[0-9a-f]{32}$'`,
    ),
    check(
      "policy_versions_approved_at_ms",
      sql`${table.approvedAt} is null
        or ${table.approvedAt} = date_trunc('milliseconds', ${table.approvedAt})`,
    ),
    check(
      "policy_versions_created_at_ms",
      sql`${table.createdAt} = date_trunc('milliseconds', ${table.createdAt})`,
    ),
  ],
).enableRLS();

export type PolicyVersionRow = typeof policyVersions.$inferSelect;
export type NewPolicyVersionRow = typeof policyVersions.$inferInsert;
