import type { JSX, ReactNode } from "react";

import { AuthFrame } from "@/components/auth-frame";

/**
 * The one door: sign in, the second factor and self sign-up share this frame, so the three read
 * as steps of one entrance. Claiming an invitation wears the same frame one segment over.
 */
export default function SignInLayout({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return <AuthFrame>{children}</AuthFrame>;
}
