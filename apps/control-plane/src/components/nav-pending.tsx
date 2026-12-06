"use client";

import { cn } from "@mcpshield/ui/lib/utils";
import { useLinkStatus } from "next/link";
import type { JSX } from "react";

/**
 * The mark a link wears while the page behind it is still being rendered.
 *
 * Nineteen routes of this console are `force-dynamic`, so a click is a full server round trip, and
 * until it lands nothing on the screen moves: the reader concludes the click missed and presses
 * again. The usual answer — a `loading.tsx` in the group — is not available here. A `loading.tsx`
 * is a Suspense boundary, Next streams its fallback with status 200 before the page body runs, and
 * `notFound()` / `forbidden()` can no longer change the status afterwards; the console's real 403s
 * and 404s are pinned by the end-to-end suite. So the feedback comes from the client, from inside
 * the link that was clicked, where it cannot touch a status at all.
 *
 * `useLinkStatus()` reads the nearest parent `<Link>`, which is why this must be rendered as a
 * child of one. Outside a link the context default answers `pending: false`, so a stray mount is
 * inert rather than broken.
 *
 * The mark is a thin pulsing bar in the accent, placed absolutely: no element changes size, so
 * nothing on the screen shifts when it appears — the jumpiness this is meant to cure is not worth
 * curing with more of it. The caller passes the edge it wants (`inset-x-3 bottom-1 h-[2px]`), this
 * component owns the colour and the pulse. `aria-hidden`, because the browser already announces a
 * navigation and a live region firing on every click would be noise.
 *
 * Deliberately not a spinner: under `prefers-reduced-motion` a suppressed `animate-spin` leaves a
 * static ring that reads as an ornament, while a static accent bar still answers the only question
 * the reader has — which item did I just click.
 */
export function NavPending({ className }: { readonly className?: string }): JSX.Element | null {
  const { pending } = useLinkStatus();
  if (!pending) {
    return null;
  }
  return (
    <span
      aria-hidden="true"
      className={cn(
        "pointer-events-none absolute rounded-full bg-accent motion-safe:animate-pulse",
        className,
      )}
    />
  );
}
