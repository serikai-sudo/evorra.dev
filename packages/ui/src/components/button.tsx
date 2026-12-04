import type { ComponentPropsWithoutRef, ReactNode } from "react";

import { cn, focusRing } from "../lib/utils";

/**
 * The one button. Four variants and two sizes, and nothing else draws a button in the product: a
 * link that should look like one takes `buttonClassName()`.
 *
 * `loading` is the pending state of a form action: it disables the control and announces
 * `aria-busy`, and the caller swaps the label ("Checking…") because the words are the caller's.
 * `type` defaults to `button` so a button inside a form does not submit it by accident.
 */

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "sm" | "md";

const VARIANT: Readonly<Record<ButtonVariant, string>> = {
  primary: "bg-accent text-accent-fg hover:bg-accent-strong",
  secondary:
    "border border-line-strong bg-surface text-ink-strong hover:border-accent hover:text-accent-strong",
  ghost: "text-ink-muted hover:bg-surface-2 hover:text-ink-strong",
  danger: "bg-err-fg text-accent-fg hover:bg-err-fg/90",
};

const SIZE: Readonly<Record<ButtonSize, string>> = {
  sm: "h-9 gap-1.5 px-3 text-sm",
  md: "h-10 gap-2 px-4 text-body",
};

export type ButtonStyle = {
  readonly variant?: ButtonVariant;
  readonly size?: ButtonSize;
  /** Full width of its container. */
  readonly block?: boolean;
};

/** The classes of a button, for an anchor or a `Link` that must look like one. */
export function buttonClassName({
  variant = "primary",
  size = "md",
  block = false,
}: ButtonStyle = {}): string {
  return cn(
    "inline-flex cursor-pointer items-center justify-center rounded-lg font-semibold whitespace-nowrap select-none",
    focusRing,
    "disabled:cursor-default disabled:opacity-60 aria-disabled:cursor-default aria-disabled:opacity-60",
    VARIANT[variant],
    SIZE[size],
    block && "w-full",
  );
}

export type ButtonProps = ComponentPropsWithoutRef<"button"> &
  ButtonStyle & {
    /** A form action in flight: disabled and `aria-busy`. */
    readonly loading?: boolean;
    readonly leading?: ReactNode;
    readonly trailing?: ReactNode;
  };

export function Button({
  variant,
  size,
  block,
  loading = false,
  leading,
  trailing,
  className,
  type = "button",
  disabled = false,
  children,
  ...rest
}: ButtonProps): ReactNode {
  const style: ButtonStyle = {
    ...(variant === undefined ? {} : { variant }),
    ...(size === undefined ? {} : { size }),
    ...(block === undefined ? {} : { block }),
  };
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading ? true : undefined}
      className={cn(buttonClassName(style), className)}
      {...rest}
    >
      {leading}
      {children}
      {trailing}
    </button>
  );
}
