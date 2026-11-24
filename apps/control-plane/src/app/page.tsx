import type { JSX } from "react";

import { HealthIndicator } from "@/components/health-indicator";

// Health is evaluated per request, never at build time.
export const dynamic = "force-dynamic";

export default function HomePage(): JSX.Element {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col gap-4 px-6 py-16">
      <h1 className="text-2xl font-semibold tracking-tight">mcpshield.dev — control plane</h1>
      <HealthIndicator />
    </main>
  );
}
