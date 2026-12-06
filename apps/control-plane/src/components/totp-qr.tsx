import type { JSX } from "react";

import { qrRects, qrViewBox, type QrMatrix } from "@/lib/qr-view";

/**
 * The enrolment key as a square a phone camera can read, drawn from a matrix the server encoded.
 *
 * The pattern of `benchmark-gauge.tsx`: the name is on the wrapping element as `role="img"`, the
 * `<svg>` itself is hidden from assistive technology, and everything the square carries is also on
 * the page as text — the key in base32 and the `otpauth://` link, both beside it. A reader who
 * cannot use a camera loses nothing here.
 *
 * One `<rect>` per horizontal run of dark modules, written as JSX. No `dangerouslySetInnerHTML`:
 * the repo has none, and a square assembled as a string is a string nobody type-checks.
 *
 * `bg-page` on the wrapper, not a painted field rect: the quiet zone has to be light whatever
 * surface the square sits on, and the padding carries it past the four modules in the viewBox.
 * `crispEdges` because antialiasing between adjacent rects is what makes a small square fail to
 * scan.
 */
export function TotpQr({
  matrix,
  label,
}: {
  readonly matrix: QrMatrix;
  readonly label: string;
}): JSX.Element {
  return (
    <div
      role="img"
      aria-label={label}
      data-testid="totp-qr"
      className="w-fit rounded-xl border border-line bg-page p-3 text-ink-strong"
    >
      <svg
        viewBox={qrViewBox(matrix)}
        className="block size-[168px]"
        aria-hidden="true"
        focusable="false"
        shapeRendering="crispEdges"
      >
        {qrRects(matrix).map((rect) => (
          <rect
            key={`${String(rect.y)}:${String(rect.x)}`}
            x={rect.x}
            y={rect.y}
            width={rect.width}
            height={1}
            fill="currentColor"
          />
        ))}
      </svg>
    </div>
  );
}
