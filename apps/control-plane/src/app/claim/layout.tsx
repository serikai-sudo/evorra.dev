import type { JSX, ReactNode } from "react";

import { AuthFrame } from "@/components/auth-frame";

/**
 * Claiming an invitation is an entrance, not a console screen: the visitor has no account yet, so
 * there is no shell, no navigation and no session to read. Same frame as `/signin`, one width
 * wider, because the form carries three steps and an authenticator key.
 */
export default function ClaimLayout({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return <AuthFrame width="wide">{children}</AuthFrame>;
}
