import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";
import { z } from "zod";

import { readControlPlaneEnv } from "@/env";

const HEALTH_TIMEOUT_MS = 2000;

const healthResponseSchema = z.object({ status: z.literal("ok") });

export type HealthStatus = "ok" | "down";

/** Fails closed: unreachable, non-2xx, timed out or malformed responses are reported as "down". */
async function fetchApiHealth(apiUrl: string): Promise<HealthStatus> {
  try {
    const response = await fetch(new URL("/health", apiUrl), {
      cache: "no-store",
      signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
    });
    if (!response.ok) {
      return "down";
    }
    const body: unknown = await response.json();
    return healthResponseSchema.safeParse(body).success ? "ok" : "down";
  } catch {
    return "down";
  }
}

export async function HealthIndicator(): Promise<JSX.Element> {
  const { API_URL } = readControlPlaneEnv();
  const status = await fetchApiHealth(API_URL);
  const healthy = status === "ok";

  return (
    <p
      role="status"
      data-testid="health-indicator"
      data-status={status}
      className={cn(
        "inline-flex w-fit items-center gap-2 rounded-md border px-3 py-1 text-sm",
        healthy ? "text-success" : "text-destructive",
      )}
    >
      <span
        aria-hidden="true"
        className={cn("size-2 rounded-full", healthy ? "bg-success" : "bg-destructive")}
      />
      API: {status}
    </p>
  );
}
