import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

import type { RichText as RichTextValue } from "@/lib/fixtures";

/** Renders text with emphasised fragments; React escapes every fragment. */
export function RichText({ value }: { readonly value: RichTextValue }): JSX.Element {
  return (
    <>
      {value.map((part, index) =>
        typeof part === "string" ? (
          part
        ) : (
          <b
            // Fragments are static and never reordered.
            key={index}
            className={cn(
              "font-semibold",
              part.tone === "accent" && "text-accent-strong",
              part.tone === "danger" && "text-err-fg",
            )}
          >
            {part.strong}
          </b>
        ),
      )}
    </>
  );
}
