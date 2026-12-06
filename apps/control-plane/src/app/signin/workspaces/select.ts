"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { readDatabaseConfig } from "@/env";
import { recordLogin } from "@/lib/operator-audit";
import { sharedDatabase } from "@/lib/backend";
import { readOperatorIdentity, WORKSPACE_COOKIE } from "@/lib/session";
import { listWorkspaceAccess } from "@/lib/workspace-access";

export async function selectWorkspace(workspace: string): Promise<void> {
  const identity = await readOperatorIdentity();
  const config = readDatabaseConfig(process.env);
  if (!identity || config.kind !== "present") redirect("/signin");
  if (typeof workspace !== "string") redirect("/signin/workspaces");
  const memberships = await listWorkspaceAccess(sharedDatabase(config.value), identity.sub);
  const access = memberships.find(({ workspaceId }) => workspaceId === workspace);
  if (!access) redirect("/signin/workspaces");
  if (memberships.length > 1)
    await recordLogin(config.value, identity.sub, "success", access.workspaceId);
  (await cookies()).set(WORKSPACE_COOKIE, access.workspaceId, {
    httpOnly: true,
    secure: (await headers()).get("x-forwarded-proto") === "https",
    sameSite: "strict",
    path: "/",
  });
  redirect("/policies");
}
