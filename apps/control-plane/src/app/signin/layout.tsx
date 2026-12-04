import type { JSX, ReactNode } from "react";

import { SignInPanel } from "@/components/sign-in-panel";

/**
 * The one door: sign in, the second factor and self sign-up share this frame, so the three read
 * as steps of one entrance. The panel is the left half on a wide screen and a slim strip above the
 * form on a phone, so a 360 px screen sees the form first.
 */
export default function SignInLayout({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <SignInPanel />
      <main className="flex items-start justify-center px-5 py-10 sm:px-8 lg:items-center lg:px-12 lg:py-14">
        <div className="w-full max-w-[400px]">{children}</div>
      </main>
    </div>
  );
}
