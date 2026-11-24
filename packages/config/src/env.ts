import type { z } from "zod";

/**
 * Thrown when environment configuration does not match its schema.
 * The message lists variable names only — never values — so secrets
 * such as DATABASE_URL cannot leak into logs.
 */
export class EnvValidationError extends Error {
  public readonly invalidKeys: readonly string[];

  public constructor(invalidKeys: readonly string[]) {
    super(`Invalid environment configuration. Check variables: ${invalidKeys.join(", ")}`);
    this.name = "EnvValidationError";
    this.invalidKeys = invalidKeys;
  }
}

export type EnvSource = Readonly<Record<string, string | undefined>>;

/**
 * Validates an environment source against a zod schema at the process boundary.
 * Fails closed: any invalid or missing variable aborts with EnvValidationError.
 */
export function parseEnv<TSchema extends z.ZodType>(
  schema: TSchema,
  source: EnvSource,
): z.output<TSchema> {
  const result = schema.safeParse(source);
  if (!result.success) {
    const keys = [
      ...new Set(result.error.issues.map((issue) => issue.path.map(String).join(".") || "(root)")),
    ].sort();
    throw new EnvValidationError(keys);
  }
  return result.data;
}
