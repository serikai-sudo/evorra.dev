import type { ReactNode } from "react";

import { cn } from "../lib/utils";
import { Badge } from "./badge";

export type OperatorRoleName = "admin" | "operator" | "reviewer";

/** `admin > operator > reviewer`: the order the resolver uses, so the UI shows the same one. */
export const ROLE_ORDER: readonly OperatorRoleName[] = ["admin", "operator", "reviewer"];

/**
 * Three looks for three rights, none borrowed from a state. A role is not a warning, so the
 * reviewer chip is neutral; the two roles that may change the register climb the accent.
 */
const ROLE_STYLE: Readonly<Record<OperatorRoleName, string>> = {
  admin: "bg-accent text-accent-fg ring-0",
  operator: "bg-accent-soft text-accent-strong ring-0",
  reviewer: "",
};

/** The strongest role an operator holds. A list of roles reads as the rights it grants. */
export function highestRole(roles: readonly string[]): OperatorRoleName | undefined {
  return ROLE_ORDER.find((candidate) => roles.includes(candidate));
}

export function RoleChip({
  role,
  className,
}: {
  readonly role: OperatorRoleName;
  readonly className?: string;
}): ReactNode {
  return (
    <Badge tone="neutral" data-role={role} className={cn(ROLE_STYLE[role], className)}>
      {role}
    </Badge>
  );
}
