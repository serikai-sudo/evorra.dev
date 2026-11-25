import { parseEnv, type EnvSource } from "@mcpshield/config/env";
import { databaseEnvSchema } from "@mcpshield/db";
import {
  OpenAiCompatibleModelEnvSchema,
  type OpenAiCompatibleModelEnv,
} from "@mcpshield/policy-compiler";
import { z } from "zod";

/** Server-side configuration of the control plane. Never exposed to the browser. */
export const controlPlaneEnvSchema = z.object({
  API_URL: z.url({ protocol: /^https?$/ }).default("http://127.0.0.1:4000"),
});

export type ControlPlaneEnv = z.output<typeof controlPlaneEnvSchema>;

export function readControlPlaneEnv(): ControlPlaneEnv {
  return parseEnv(controlPlaneEnvSchema, process.env);
}

/**
 * An optional backend: `absent` is the explicit demo mode (fixtures, labelled as such);
 * `invalid` fails closed (the feature reports "unavailable", never falls back to fixtures).
 * Values never leave this module in errors.
 */
export type OptionalConfig<T> =
  | { readonly kind: "absent" }
  | { readonly kind: "invalid" }
  | { readonly kind: "present"; readonly value: T };

/** `DATABASE_URL` set: the audit card reads the live hash chain. */
export function readDatabaseConfig(source: EnvSource): OptionalConfig<string> {
  if (source["DATABASE_URL"] === undefined) {
    return { kind: "absent" };
  }
  const parsed = databaseEnvSchema.safeParse({ DATABASE_URL: source["DATABASE_URL"] });
  return parsed.success
    ? { kind: "present", value: parsed.data.DATABASE_URL }
    : { kind: "invalid" };
}

export const MODEL_ENV_KEYS = [
  "MCPSHIELD_MODEL_BASE_URL",
  "MCPSHIELD_MODEL_API_KEY",
  "MCPSHIELD_MODEL_NAME",
  "MCPSHIELD_MODEL_TIMEOUT_MS",
  "MCPSHIELD_MODEL_MAX_RESPONSE_BYTES",
] as const;

/** All or nothing: one `MCPSHIELD_MODEL_*` set means a model is configured and must parse. */
export function readModelConfig(source: EnvSource): OptionalConfig<OpenAiCompatibleModelEnv> {
  if (MODEL_ENV_KEYS.every((key) => source[key] === undefined)) {
    return { kind: "absent" };
  }
  const subset = Object.fromEntries(MODEL_ENV_KEYS.map((key) => [key, source[key]]));
  const parsed = OpenAiCompatibleModelEnvSchema.safeParse(subset);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}
