import { highestRole, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { createHash } from "node:crypto";
import { operatorAccounts } from "@mcpshield/db";
import { eq } from "drizzle-orm";
import { cookies } from "next/headers";

import { readDatabaseConfig } from "@/env";
import { sharedDatabase } from "./backend";
import { listWorkspaceAccess } from "./workspace-access";
import { getOperatorAuth } from "./operator-auth";

export const WORKSPACE_COOKIE = "evorra_workspace";
export const SESSION_COOKIE = "evorra_session";
/** Carries the subject between the password step and the TOTP step. Two minutes, then gone. */
export const MFA_COOKIE = "evorra_mfa";

export type OperatorSession = {
  readonly workspaceId: string;
  readonly workspaceName: string;
  readonly sub: string;
  readonly email: string;
  readonly roles: readonly OperatorRoleName[];
  readonly role: OperatorRoleName;
};

/**
 * Why a screen has no session. `unauthenticated` is the ordinary case and sends the visitor to the
 * sign in page; `misconfigured` means the deployment itself cannot authenticate anybody, and a
 * redirect would only loop, so the page says so instead.
 */
export type SessionState =
  | { readonly kind: "signed_in"; readonly session: OperatorSession }
  | { readonly kind: "unauthenticated" }
  | { readonly kind: "misconfigured"; readonly code: string };

async function verifiedClaims() {
  const auth = getOperatorAuth();
  if (!auth.ok) return undefined;
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  const result = auth.resolver.authorize(token, "any");
  return result.ok ? result.claims : undefined;
}

export async function readOperatorIdentity(): Promise<{ readonly sub: string } | undefined> {
  const config = readDatabaseConfig(process.env);
  const claims = await verifiedClaims();
  if (!claims || config.kind !== "present") return undefined;
  const db = sharedDatabase(config.value);
  const [account] = await db
    .select({ active: operatorAccounts.active })
    .from(operatorAccounts)
    .where(eq(operatorAccounts.sub, claims.sub))
    .limit(1);
  return account?.active === true ? { sub: claims.sub } : undefined;
}

export async function readSession(): Promise<SessionState> {
  const auth = getOperatorAuth();
  if (!auth.ok) return { kind: "misconfigured", code: auth.code };
  const config = readDatabaseConfig(process.env);
  const claims = await verifiedClaims();
  if (!claims) return { kind: "unauthenticated" };
  if (config.kind === "absent" && process.env["EVORRA_FIXTURE_MODE"] === "true") {
    const { sub, roles } = claims;
    const role = highestRole(roles);
    if (!role) return { kind: "unauthenticated" };
    const workspaceId = "demo-" + createHash("sha256").update(sub).digest("hex").slice(0, 32);
    return {
      kind: "signed_in",
      session: { sub, email: sub, role, roles, workspaceId, workspaceName: "Demo" },
    };
  }
  if (config.kind !== "present") return { kind: "unauthenticated" };
  const selected = (await cookies()).get(WORKSPACE_COOKIE)?.value;
  const allowed = await listWorkspaceAccess(sharedDatabase(config.value), claims.sub, selected);
  const [access] = allowed;
  if (allowed.length !== 1 || !access) return { kind: "unauthenticated" };
  const role = highestRole(access.roles);
  if (!role) return { kind: "unauthenticated" };
  return {
    kind: "signed_in",
    session: {
      sub: claims.sub,
      email: claims.sub,
      roles: access.roles,
      role,
      workspaceId: access.workspaceId,
      workspaceName: access.name,
    },
  };
}

/** `admin > operator > reviewer`. A screen asks for the weakest role that may see it. */
export function hasRole(session: OperatorSession, required: OperatorRoleName): boolean {
  const order: readonly OperatorRoleName[] = ["reviewer", "operator", "admin"];
  return order.indexOf(session.role) >= order.indexOf(required);
}
