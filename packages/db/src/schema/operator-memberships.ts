import { sql } from "drizzle-orm";
import {
  boolean,
  check,
  index,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
} from "drizzle-orm/pg-core";

import { operatorAccounts } from "./operator-accounts";
import { workspaceColumn } from "./workspace-access";

export const operatorMemberships = pgTable(
  "operator_memberships",
  {
    workspaceId: workspaceColumn().notNull(),
    sub: text("sub")
      .notNull()
      .references(() => operatorAccounts.sub),
    roles: jsonb("roles").notNull(),
    active: boolean("active").default(true).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
  },
  (table) => [
    primaryKey({ columns: [table.workspaceId, table.sub] }),
    index("operator_memberships_subject").on(table.sub, table.workspaceId),
    check(
      "operator_memberships_roles",
      sql`jsonb_typeof(${table.roles}) = 'array'
      AND jsonb_array_length(${table.roles}) BETWEEN 1 AND 3
      AND ${table.roles} <@ '["reviewer", "operator", "admin"]'::jsonb`,
    ),
  ],
).enableRLS();
