import { useId, type ComponentPropsWithoutRef, type ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * A labelled form control with its helper text wired to it.
 *
 * `Field` owns the ids: the label points at the control, and the hint and the error are joined
 * into `aria-describedby`, so a screen reader hears them when the control takes focus. The
 * control itself is rendered by the caller through a render function, which is how the ids reach
 * an `Input`, a `Textarea`, a `Select` or anything else without a context or a clone.
 */

export type FieldControlProps = {
  readonly id: string;
  readonly "aria-describedby"?: string;
  readonly "aria-invalid"?: true;
  readonly required?: true;
};

export function Label({ className, ...rest }: ComponentPropsWithoutRef<"label">): ReactNode {
  return <label className={cn("text-sm font-medium text-ink-muted", className)} {...rest} />;
}

export function Field({
  label,
  hint,
  error,
  required = false,
  className,
  children,
}: {
  readonly label: ReactNode;
  /** One line under the control. Linked, so it is read with the control. */
  readonly hint?: ReactNode;
  /** The problem with the value. Announced, and the control is marked invalid. */
  readonly error?: ReactNode;
  readonly required?: boolean;
  readonly className?: string;
  readonly children: (control: FieldControlProps) => ReactNode;
}): ReactNode {
  const id = useId();
  const controlId = `${id}-control`;
  const hintId = hint === undefined ? undefined : `${id}-hint`;
  const errorId = error === undefined ? undefined : `${id}-error`;
  const describedBy = [hintId, errorId].filter((part) => part !== undefined).join(" ");
  const control: FieldControlProps = {
    id: controlId,
    ...(describedBy === "" ? {} : { "aria-describedby": describedBy }),
    ...(error === undefined ? {} : { "aria-invalid": true as const }),
    ...(required ? { required: true as const } : {}),
  };
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <Label htmlFor={controlId}>
        {label}
        {required ? (
          <span aria-hidden="true" className="text-err-fg">
            {" "}
            *
          </span>
        ) : null}
      </Label>
      {children(control)}
      {hint === undefined ? null : (
        <p id={hintId} className="text-sm text-ink-soft">
          {hint}
        </p>
      )}
      {error === undefined ? null : (
        <p id={errorId} role="alert" className="text-sm text-err-fg">
          {error}
        </p>
      )}
    </div>
  );
}

/** The box of every text control. */
export const controlClassName =
  "block w-full rounded-lg border border-line-strong bg-surface px-3.5 py-2.5 text-body text-ink-strong outline-none placeholder:text-ink-dim focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent-ring disabled:opacity-60 aria-invalid:border-err-fg";

export function Input({
  className,
  invalid = false,
  ...rest
}: ComponentPropsWithoutRef<"input"> & { readonly invalid?: boolean }): ReactNode {
  return (
    <input
      className={cn(controlClassName, className)}
      {...(invalid ? { "aria-invalid": true } : {})}
      {...rest}
    />
  );
}

export function Textarea({
  className,
  invalid = false,
  bare = false,
  ...rest
}: ComponentPropsWithoutRef<"textarea"> & {
  readonly invalid?: boolean;
  /** No box: the rule editor, which is a card of its own and sizes itself to its text. */
  readonly bare?: boolean;
}): ReactNode {
  return (
    <textarea
      className={cn(
        bare
          ? "field-sizing-content block w-full resize-none bg-transparent outline-none focus-visible:rounded-md focus-visible:ring-2 focus-visible:ring-accent-ring"
          : cn(controlClassName, "min-h-24 resize-y"),
        className,
      )}
      {...(invalid ? { "aria-invalid": true } : {})}
      {...rest}
    />
  );
}

export function Select({
  className,
  invalid = false,
  ...rest
}: ComponentPropsWithoutRef<"select"> & { readonly invalid?: boolean }): ReactNode {
  return (
    <span className="relative block">
      <select
        className={cn(controlClassName, "appearance-none pr-9", className)}
        {...(invalid ? { "aria-invalid": true } : {})}
        {...rest}
      />
      <svg
        aria-hidden="true"
        width={16}
        height={16}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={2}
        strokeLinecap="round"
        strokeLinejoin="round"
        className="pointer-events-none absolute top-1/2 right-3 -translate-y-1/2 text-ink-soft"
      >
        <path d="m6 9 6 6 6-6" />
      </svg>
    </span>
  );
}
