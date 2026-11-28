import type { ReactNode } from "react";

import { cn } from "../lib/utils";

export type OperatorRoleName = "admin" | "operator" | "reviewer";

/** `admin > operator > reviewer`: the order the resolver uses, so the UI shows the same one. */
export const ROLE_ORDER: readonly OperatorRoleName[] = ["admin", "operator", "reviewer"];

const ROLE_STYLE: Readonly<Record<OperatorRoleName, string>> = {
  admin: "bg-accent-soft text-accent",
  operator: "bg-info-bg text-info-fg",
  reviewer: "bg-warn-bg text-warn-fg",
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
    <span
      className={cn(
        "inline-flex items-center rounded-full px-2.5 py-1",
        "text-[11.5px] font-semibold",
        ROLE_STYLE[role],
        className,
      )}
    >
      {role}
    </span>
  );
}
