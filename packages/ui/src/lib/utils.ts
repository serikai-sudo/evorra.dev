import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

/**
 * The names of the type scale (`typography.css`). tailwind-merge only knows Tailwind's default
 * size names, and reads any other `text-*` class as a text colour, so without this list
 * `cn("text-body", "text-ink-muted")` would drop the size as a "conflicting colour".
 */
export const TYPE_SCALE = [
  "hero",
  "display",
  "h1",
  "h2",
  "h3",
  "body-lg",
  "body",
  "sm",
  "label",
] as const;

const twMerge = extendTailwindMerge({
  extend: {
    classGroups: {
      "font-size": [{ text: [...TYPE_SCALE] }],
    },
  },
});

/** Merges conditional class names and resolves Tailwind conflicts (shadcn convention). */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

/**
 * The focus ring of every interactive primitive. The same colour as the base `:focus-visible`
 * outline in `tokens.css`; the outline is switched off here so a control does not draw both.
 */
export const focusRing =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-ring focus-visible:ring-offset-2 focus-visible:ring-offset-page";
