import {
  hostHeaderValidationResponse,
  localhostAllowedHostnames,
  localhostAllowedOrigins,
  originValidationResponse,
} from "@modelcontextprotocol/server";

import { inWorkspace } from "@/lib/workspace-context";
import { getLiveMcpServer, machineWorkspace } from "@/lib/mcp-server";

/**
 * The MCP endpoint: the first place in this product where a real `tools/call` reaches a real
 * policy-enforced server. Everything that decides anything lives behind it — identity resolves the
 * caller, the worker PDP judges the call, the audit sink records it and only then is the upstream
 * reached — so this file does three things and no more: refuse what must not reach the server,
 * hand the request over, and say 503 when there is no server to hand it to.
 *
 * `POST` only. The modern Streamable HTTP exchange is a single POST; `GET` and `DELETE` belong to
 * 2025-era sessions, which this endpoint does not serve, and anything else is not a method here.
 */

export const dynamic = "force-dynamic";

function methodNotAllowed(): Response {
  return new Response(null, { status: 405, headers: { allow: "POST" } });
}

export async function POST(request: Request): Promise<Response> {
  // DNS-rebinding and cross-origin guards from the SDK itself, before anything else runs: a
  // browser page on another origin must not be able to drive this endpoint, and the control plane
  // is loopback-only, so the allowed sets are the loopback ones.
  const refused =
    hostHeaderValidationResponse(request, localhostAllowedHostnames()) ??
    originValidationResponse(request, localhostAllowedOrigins());
  if (refused !== undefined) {
    return refused;
  }

  const workspace = await machineWorkspace(request);
  if (!workspace) return new Response(null, { status: 403 });
  return inWorkspace(workspace, () => serve(request));
}

async function serve(request: Request): Promise<Response> {
  const result = await getLiveMcpServer();
  if (!result.ok) {
    // Fail closed, and say nothing about which variable is missing.
    return new Response(null, { status: 503 });
  }
  const { handler, pdp } = result.live;
  // The PDP is the one part that can be temporarily absent while the process lives: a worker that
  // crashed is respawning. Serving now would deny every call anyway, with an audit record for each.
  if (pdp.status().state !== "ready") {
    return new Response(null, { status: 503, headers: { "retry-after": "1" } });
  }
  return handler.fetch(request);
}

export function GET(): Response {
  return methodNotAllowed();
}

export function DELETE(): Response {
  return methodNotAllowed();
}

export function PUT(): Response {
  return methodNotAllowed();
}

export function PATCH(): Response {
  return methodNotAllowed();
}
