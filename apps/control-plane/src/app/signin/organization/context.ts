import { redirect } from "next/navigation";

import { readDatabaseConfig } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import { readOperatorIdentity } from "@/lib/session";

export async function applicationContext() {
  const identity = await readOperatorIdentity();
  if (!identity) redirect("/signin");
  const config = readDatabaseConfig(process.env);
  if (config.kind !== "present") throw new Error("application_database_unavailable");
  return {
    actor: identity.sub,
    db: sharedDatabase(config.value),
    reviewers: process.env["EVORRA_ORGANIZATION_REVIEWERS"],
  };
}
