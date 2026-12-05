import { highestRole, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { cookies } from "next/headers";

import { getOperatorAuth } from "./operator-auth";

/**
 * Who is using this control plane, as every protected screen reads it.
 *
 * The session is the operator token of step 20a in an httpOnly cookie. It is verified on every
 * request by the same resolver that would verify it anywhere else: signature, audience, issuer,
 * lifetime and the MFA flag. Nothing here trusts the cookie's contents before that check, and the
 * roles a screen gates on come from the verified claims, never from a separate store a request
 * could point at.
 */

export const SESSION_COOKIE = "evorra_session";
/** Carries the subject between the password step and the TOTP step. Two minutes, then gone. */
export const MFA_COOKIE = "evorra_mfa";

export type OperatorSession = {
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

export async function readSession(): Promise<SessionState> {
  const auth = getOperatorAuth();
  if (!auth.ok) {
    return { kind: "misconfigured", code: auth.code };
  }
  const store = await cookies();
  const token = store.get(SESSION_COOKIE)?.value;
  if (token === undefined || token === "") {
    return { kind: "unauthenticated" };
  }
  // "any" authenticates without demanding a role. A route that needs one checks it itself, and a
  // route that forgot to would otherwise have authentication with no authorization at all.
  const result = auth.resolver.authorize(token, "any");
  if (!result.ok) {
    return { kind: "unauthenticated" };
  }
  const roles = result.claims.roles;
  const role = highestRole(roles);
  if (role === undefined) {
    // The token schema needs at least one known role, so this cannot come from a valid token.
    return { kind: "unauthenticated" };
  }
  return {
    kind: "signed_in",
    session: { sub: result.claims.sub, email: result.claims.sub, roles, role },
  };
}

/** `admin > operator > reviewer`. A screen asks for the weakest role that may see it. */
export function hasRole(session: OperatorSession, required: OperatorRoleName): boolean {
  const order: readonly OperatorRoleName[] = ["reviewer", "operator", "admin"];
  return order.indexOf(session.role) >= order.indexOf(required);
}
