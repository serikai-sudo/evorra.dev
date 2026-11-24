import { z } from "zod";

/**
 * API process configuration, validated at the boundary (fail closed).
 * HOST defaults to loopback: the API is never exposed on all interfaces implicitly.
 *
 * Step 0 note: apps/api is a CommonJS runtime and cannot import the source-only
 * @mcpshield/config/env helper yet; semantics are kept identical (keys only, never values).
 */
export const apiEnvSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65_535).default(4000),
  HOST: z.string().min(1).default("127.0.0.1"),
});

export type ApiEnv = z.output<typeof apiEnvSchema>;

export function readApiEnv(source: Readonly<Record<string, string | undefined>>): ApiEnv {
  const result = apiEnvSchema.safeParse(source);
  if (!result.success) {
    const keys = [...new Set(result.error.issues.map((issue) => issue.path.map(String).join(".")))];
    throw new Error(
      `Invalid environment configuration. Check variables: ${keys.sort().join(", ")}`,
    );
  }
  return result.data;
}
