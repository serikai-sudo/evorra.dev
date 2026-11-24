import { parseEnv, type EnvSource } from "@mcpshield/config/env";
import { z } from "zod";

/** DATABASE_URL is required and has no default: no implicit credentials. */
export const databaseEnvSchema = z.object({
  DATABASE_URL: z.url({ protocol: /^postgres(?:ql)?$/ }),
});

export type DatabaseEnv = z.output<typeof databaseEnvSchema>;

export function readDatabaseEnv(source: EnvSource): DatabaseEnv {
  return parseEnv(databaseEnvSchema, source);
}
