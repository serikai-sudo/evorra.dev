import { sql } from "drizzle-orm";
import { check, pgTable, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";

import { operatorAccounts } from "./operator-accounts";
import { workspaces } from "./workspaces";

export const organizationApplications = pgTable(
  "organization_applications",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    legalName: text("legal_name").notNull(),
    jurisdiction: text("jurisdiction").notNull(),
    registrationNumber: text("registration_number").notNull(),
    applicant: text("applicant")
      .notNull()
      .references(() => operatorAccounts.sub),
    confirmation: uuid("confirmation").defaultRandom().notNull(),
    status: text("status").default("pending").notNull(),
    reviewer: text("reviewer").references(() => operatorAccounts.sub),
    reviewedAt: timestamp("reviewed_at", { withTimezone: true }),
    workspaceId: text("workspace_id").references(() => workspaces.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("organization_application_pending")
      .on(table.applicant)
      .where(sql`${table.status} = 'pending'`),
    uniqueIndex("organization_application_verified")
      .on(table.jurisdiction, table.registrationNumber)
      .where(sql`${table.status} = 'approved'`),
    check(
      "organization_application_decision",
      sql`(
      (${table.status} = 'pending' AND ${table.reviewer} IS NULL AND ${table.reviewedAt} IS NULL AND ${table.workspaceId} IS NULL)
      OR (${table.status} IN ('approved','rejected') AND ${table.reviewer} IS NOT NULL AND ${table.reviewer} <> ${table.applicant}
      AND ${table.reviewedAt} IS NOT NULL AND (${table.status} = 'approved') = (${table.workspaceId} IS NOT NULL))
    )`,
    ),
  ],
).enableRLS();
