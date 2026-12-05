import { workspaceResponse } from "@/lib/workspace-request";
import { getLiveMcpServer } from "@/lib/mcp-server";
import { renderPrometheus } from "@/lib/metrics-sink";

/**
 * The reader the factory's counters never had. Until this route existed, overload was fail-closed
 * but invisible: a request turned away at admission leaves nothing in the audit trail by design,
 * so without a metrics reader a flood was indistinguishable from quiet.
 *
 * It serves this process only. The control plane binds to `127.0.0.1` (CLAUDE.md §5.1), so the
 * endpoint is reachable from the host and nowhere else; an authenticated metrics endpoint belongs
 * with the operator contour of step 20b, not here.
 */

export const dynamic = "force-dynamic";

/** Prometheus text exposition, with the version the format has carried since 0.0.4. */
const CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";

async function readMetrics(): Promise<Response> {
  const result = await getLiveMcpServer();
  if (!result.ok) {
    // No server, no counters. A zero would be a lie: it reads as "nothing happened" when in fact
    // nothing is running. The code says which, and the body never names the variable at fault.
    return new Response("# evorra metrics unavailable\n", {
      status: 503,
      headers: { "content-type": CONTENT_TYPE },
    });
  }
  return new Response(renderPrometheus(result.live.metrics.snapshot()), {
    status: 200,
    headers: { "content-type": CONTENT_TYPE },
  });
}

export async function GET(): Promise<Response> {
  return workspaceResponse(readMetrics);
}
