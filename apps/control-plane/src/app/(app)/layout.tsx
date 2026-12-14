import { redirect } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { AppShell, type NavEntry, type ShellOperator } from "@/components/app-shell";
import { isAdmissionReviewer, reviewerAllowlist } from "@/lib/admissions";
import { hasRole, readOperatorIdentity, readSession } from "@/lib/session";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";

/**
 * The frame of every protected screen, and the one place the session is read.
 *
 * Not middleware. Middleware runs on the Edge runtime in this build of Next, and the operator
 * contour needs `node:crypto` for Ed25519, scrypt and constant-time comparison. A layout is a
 * Server Component on Node, and every screen under this group passes through it, so it is a real
 * choke point rather than a convenience.
 *
 * A visitor with no valid session goes to the sign in page, and so does one whose deployment
 * cannot authenticate anybody: that page carries the reason, and a screen that rendered the
 * reason itself would be a protected screen served to someone who never signed in.
 */

/** Every item, with the weakest role that may use it. */
const NAV: readonly (NavEntry & { readonly needs: OperatorRoleName })[] = [
  { id: "policies", label: "Policies", href: "/policies", needs: "reviewer" },
  { id: "servers", label: "Servers", href: "/servers/credit-dossier", needs: "reviewer" },
  { id: "evidence", label: "Evidence", href: "/evidence/credit-dossier", needs: "reviewer" },
  { id: "agents", label: "Agents", href: "/agents", needs: "operator" },
  { id: "governance", label: "Governance", href: "/governance", needs: "operator" },
  // Admin, not operator: everything on it changes who can sign in, so there is no in-page role
  // branch anywhere on that screen — an item that is not here is not in the HTML.
  { id: "team", label: "Team", href: "/team", needs: "admin" },
  // Operator, and on top of the role a place on the admissions reviewer list: see below.
  { id: "admissions", label: "Admissions", href: "/admissions", needs: "operator" },
  { id: "activity", label: "Activity", href: "/activity", needs: "reviewer" },
  { id: "docs", label: "Docs", href: "/docs", needs: "reviewer" },
];

export default async function AppLayout({
  children,
}: Readonly<{ children: ReactNode }>): Promise<JSX.Element> {
  const state = await readSession();
  if (state.kind !== "signed_in") {
    if (await readOperatorIdentity()) redirect("/signin/workspaces");
    redirect("/signin");
  }
  const session = state.session;

  // The admission register belongs to the platform, not to a workspace, so a workspace role is not
  // enough to be shown it: every tenant's own admin holds `admin`. The page asks the same question.
  const admissions = isAdmissionReviewer(session, reviewerAllowlist());
  const nav = NAV.filter(
    (item) => hasRole(session, item.needs) && (item.id !== "admissions" || admissions),
  ).map(({ id, label, href }) => ({
    id,
    label,
    href,
  }));

  const operator: ShellOperator = {
    email: session.email,
    role: session.role,
    workspaceName: session.workspaceName,
  };

  return (
    <AppShell nav={nav} operator={operator}>
      {children}
    </AppShell>
  );
}
