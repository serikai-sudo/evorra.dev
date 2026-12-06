"use client";

import { useState, type ComponentPropsWithoutRef, type ReactNode } from "react";

import { cn, focusRing } from "../lib/utils";
import { controlClassName } from "./field";

/**
 * A password box with a reveal toggle. Takes no `type`: the component owns it, which is the whole
 * point, and a caller who could pass `type="text"` would have a password field that is never one.
 *
 * Everything else is spread onto the `input`, so `Field`'s render prop keeps wiring the id, the
 * label, `aria-describedby` and `required` exactly as it does for `Input`.
 *
 * The toggle is named by text inside it rather than by `aria-label`. The accessible name is the
 * same either way, but `aria-label` is matched by Playwright's `getByLabel` on *any* element, so
 * "Show password" next to a field labelled "Password" would make `getByLabel("Password")` ambiguous
 * and break every test that reaches for the field that way.
 */
export function PasswordInput({
  className,
  invalid = false,
  ...rest
}: ComponentPropsWithoutRef<"input"> & { readonly invalid?: boolean }): ReactNode {
  const [visible, setVisible] = useState(false);
  return (
    <span className="relative block">
      <input
        type={visible ? "text" : "password"}
        className={cn(controlClassName, "pr-11", className)}
        {...(invalid ? { "aria-invalid": true } : {})}
        {...rest}
      />
      <button
        type="button"
        aria-pressed={visible}
        onClick={() => {
          setVisible((shown) => !shown);
        }}
        className={cn(
          "absolute top-1/2 right-1 flex size-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-ink-muted hover:text-ink-strong",
          focusRing,
        )}
      >
        <span className="sr-only">{visible ? "Hide password" : "Show password"}</span>
        <svg
          aria-hidden="true"
          width={18}
          height={18}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={2}
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          {visible ? (
            <>
              <path d="M3 3l18 18" />
              <path d="M10.6 5.2A9.9 9.9 0 0 1 12 5c5 0 9 4.5 9 7 0 .8-.5 1.9-1.4 3" />
              <path d="M6.4 7.4C4 9 3 11 3 12c0 2.5 4 7 9 7 1.6 0 3-.4 4.3-1.1" />
              <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
            </>
          ) : (
            <>
              <path d="M3 12c0-2.5 4-7 9-7s9 4.5 9 7c0 2.5-4 7-9 7s-9-4.5-9-7Z" />
              <circle cx={12} cy={12} r={3} />
            </>
          )}
        </svg>
      </button>
    </span>
  );
}
