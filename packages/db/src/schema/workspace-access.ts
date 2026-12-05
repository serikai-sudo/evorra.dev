import { sql } from "drizzle-orm";
import { text } from "drizzle-orm/pg-core";

import { workspaces } from "./workspaces";

const currentWorkspace = sql`nullif(current_setting('evorra.workspace_id', true), '')`;

export function workspaceColumn() {
  return text("workspace_id")
    .default(currentWorkspace)
    .references(() => workspaces.id);
}
