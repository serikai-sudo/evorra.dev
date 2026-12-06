import type { JSX } from "react";

/**
 * The shape of the activity screen while the chain is read: a header, a row of tiles, a few table
 * rows. No numbers and no words, so nothing here can be mistaken for a value, and one line a
 * screen reader hears instead of the shapes.
 *
 * Only this segment has a loading file. A `loading.tsx` is a Suspense boundary, and Next streams
 * its fallback with a 200 before the page has run, so a `notFound()` or `forbidden()` thrown
 * later cannot change the status code any more: every 404 and 403 of the console would come back
 * as 200 with the right words in the body. The route group therefore has none, and the skeleton
 * sits on the one screen that reads the most and throws nothing.
 */
export default function Loading(): JSX.Element {
  return (
    <div role="status" aria-busy="true" aria-live="polite">
      <span className="sr-only">Loading</span>
      <div aria-hidden="true" className="motion-safe:animate-pulse">
        <div className="border-b border-line px-5 py-5 sm:px-8 lg:px-10 lg:py-7">
          <div className="h-7 w-48 rounded-md bg-surface-2" />
          <div className="mt-3 h-4 w-72 max-w-full rounded-md bg-surface-2" />
        </div>
        <div className="flex flex-col gap-6 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="h-24 rounded-2xl border border-line bg-surface-2" />
            <div className="h-24 rounded-2xl border border-line bg-surface-2" />
            <div className="h-24 rounded-2xl border border-line bg-surface-2" />
          </div>
          <div className="rounded-2xl border border-line bg-surface">
            <div className="h-10 rounded-t-2xl bg-surface-2" />
            <div className="h-12 border-t border-line-soft" />
            <div className="h-12 border-t border-line-soft" />
            <div className="h-12 border-t border-line-soft" />
            <div className="h-12 border-t border-line-soft" />
          </div>
        </div>
      </div>
    </div>
  );
}
