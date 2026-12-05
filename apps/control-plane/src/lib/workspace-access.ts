import { slugSchema, type Database } from "@mcpshield/db";
import { OPERATOR_ROLES, type OperatorRole } from "@mcpshield/identity";
import { sql } from "drizzle-orm";
import { z } from "zod";

const accessRow = z.object({
  workspace_id: slugSchema,
  name: z.string().min(1),
  roles: z.array(z.enum(OPERATOR_ROLES)).min(1),
});

export type WorkspaceAccess = {
  readonly workspaceId: string;
  readonly name: string;
  readonly roles: readonly OperatorRole[];
};

export async function listWorkspaceAccess(
  db: Database,
  sub: string,
  workspaceId?: string,
): Promise<WorkspaceAccess[]> {
  if (workspaceId !== undefined && !slugSchema.safeParse(workspaceId).success) {
    return [];
  }
  const result = await db.execute(sql`
    select workspace_id, name, roles
    from evorra_operator_access(${sub}, ${workspaceId ?? null})
    order by workspace_id
  `);
  return result.rows.map((row) => {
    const parsed = accessRow.parse(row);
    return { workspaceId: parsed.workspace_id, name: parsed.name, roles: parsed.roles };
  });
}
