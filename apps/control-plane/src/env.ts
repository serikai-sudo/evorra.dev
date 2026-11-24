import { parseEnv } from "@mcpshield/config/env";
import { z } from "zod";

/** Server-side configuration of the control plane. Never exposed to the browser. */
export const controlPlaneEnvSchema = z.object({
  API_URL: z.url({ protocol: /^https?$/ }).default("http://127.0.0.1:4000"),
});

export type ControlPlaneEnv = z.output<typeof controlPlaneEnvSchema>;

export function readControlPlaneEnv(): ControlPlaneEnv {
  return parseEnv(controlPlaneEnvSchema, process.env);
}
