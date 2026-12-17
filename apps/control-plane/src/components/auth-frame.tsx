import type { JSX, ReactNode } from "react";

import { SignInPanel } from "@/components/sign-in-panel";

/**
 * The frame every page outside the console wears: the panel on the left, one column of form on the
 * right. Sign in, the second factor, self sign-up and claiming an invitation all use it, so the
 * entrance reads as one place however somebody arrives at it.
 *
 * The panel is the left half on a wide screen and a slim strip above the form on a phone, so a
 * 360 px screen sees the form first.
 *
 * `width` is a variant and not a class, because Tailwind reads the source for class names: a
 * caller passing `max-w-[520px]` would pass a string that generates no CSS. Claiming an invitation
 * is the wide one — it carries three steps, a seed and a URI, where signing in carries two fields.
 */
export type AuthFrameWidth = "narrow" | "wide" | "form";

const WIDTH: Readonly<Record<AuthFrameWidth, string>> = {
  narrow: "w-full max-w-[400px]",
  wide: "w-full max-w-[520px]",
  // The public application: two controls share a row, so the column is wider than a sign-in.
  form: "w-full max-w-[720px]",
};

export function AuthFrame({
  width = "narrow",
  panel,
  children,
}: Readonly<{
  width?: AuthFrameWidth;
  /** The left half. The sign-in panel unless a page has its own story to tell, like `/apply`. */
  panel?: ReactNode;
  children: ReactNode;
}>): JSX.Element {
  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      {panel ?? <SignInPanel />}
      <main className="flex items-start justify-center px-5 py-10 sm:px-8 lg:items-center lg:px-12 lg:py-14">
        <div className={WIDTH[width]}>{children}</div>
      </main>
    </div>
  );
}
