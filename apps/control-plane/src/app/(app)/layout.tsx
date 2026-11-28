import type { JSX, ReactNode } from "react";

import { AppShell, type NavEntry, type ShellOperator } from "@/components/app-shell";
import { hasRole, readSession } from "@/lib/session";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";

/**
 * The frame of every protected screen, and the one place the session is read.
 *
 * Not middleware. Middleware runs on the Edge runtime in this build of Next, and the operator
 * contour needs `node:crypto` for Ed25519, scrypt and constant-time comparison. A layout is a
 * Server Component on Node, and every screen under this group passes through it, so it is a real
 * choke point rather than a convenience.
 *
 * Step 2 adds the redirect to the sign in page. Until that page exists, an unauthenticated
 * visitor sees the screens with no operator in the footer, which is what they see today.
 */

/** Every item, with the weakest role that may use it. */
const NAV: readonly (NavEntry & { readonly needs: OperatorRoleName })[] = [
  { id: "policies", label: "Policies", href: "/policies", needs: "reviewer" },
  { id: "servers", label: "Servers", href: "/servers/credit-dossier", needs: "reviewer" },
  { id: "evidence", label: "Evidence", href: "/evidence/credit-dossier", needs: "reviewer" },
  { id: "agents", label: "Agents", href: "/agents", needs: "operator" },
  { id: "governance", label: "Governance", href: "/governance", needs: "operator" },
  { id: "activity", label: "Activity", href: "/activity", needs: "reviewer" },
  { id: "docs", label: "Docs", href: "/docs", needs: "reviewer" },
];

export default async function AppLayout({
  children,
}: Readonly<{ children: ReactNode }>): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;

  // No session yet means the reviewer view: the least a signed-in person could see. It never
  // shows more than a real role would, and step 2 replaces it with a redirect.
  const nav = NAV.filter((item) =>
    session === undefined ? item.needs === "reviewer" : hasRole(session, item.needs),
  ).map(({ id, label, href }) => ({ id, label, href }));

  const operator: ShellOperator | undefined =
    session === undefined ? undefined : { email: session.email, role: session.role };

  return (
    <AppShell nav={nav} operator={operator}>
      {children}
    </AppShell>
  );
}
