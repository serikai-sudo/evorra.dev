"use client";

import type { JSX } from "react";

import { signOut } from "@/app/signin/actions";

/**
 * A form, not a link. A link would sign an operator out on any GET, which another site can cause
 * by embedding it; a Server Action is a POST the framework checks the origin of.
 */
export function SignOutButton(): JSX.Element {
  return (
    <form action={signOut}>
      <button type="submit" className="text-[12px] text-ink-soft hover:text-ink">
        Sign out
      </button>
    </form>
  );
}
