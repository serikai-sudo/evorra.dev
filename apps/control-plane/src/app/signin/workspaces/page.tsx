import { Button } from "@mcpshield/ui/components/button";
import Link from "next/link";
import { redirect } from "next/navigation";
import type { JSX } from "react";

import { readDatabaseConfig } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import { readOperatorIdentity } from "@/lib/session";
import { listWorkspaceAccess } from "@/lib/workspace-access";
import { selectWorkspace } from "./select";

export const dynamic = "force-dynamic";

export default async function WorkspacePage(): Promise<JSX.Element> {
  const identity = await readOperatorIdentity();
  const config = readDatabaseConfig(process.env);
  if (!identity || config.kind !== "present") redirect("/signin");
  const access = await listWorkspaceAccess(sharedDatabase(config.value), identity.sub);
  if (access.length === 0) redirect("/signin/organization");
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Your workspaces</h1>
      <div className="my-6 flex flex-col gap-2">
        {access.map(({ workspaceId, name, roles }) => (
          <form key={workspaceId} action={selectWorkspace.bind(null, workspaceId)}>
            <Button type="submit" variant="secondary" block className="justify-between">
              <span>{name}</span>
              <span className="text-sm text-ink-muted">{roles.join(", ")}</span>
            </Button>
          </form>
        ))}
      </div>
      <Link href="/signin/organization" className="text-sm text-accent-strong hover:underline">
        Organization verification
      </Link>
    </>
  );
}
