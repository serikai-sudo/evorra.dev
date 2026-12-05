/**
 * The geometry of a QR square: the shape a matrix crosses the server/client boundary in, and the
 * rectangles that draw it.
 *
 * Not one runtime import, on purpose — the same reason `claim-view.ts` has none. The form that
 * draws the square is a client component, so every module it reaches is compiled for the browser,
 * and the encoder must not be among them: it lives in `qr-encode.ts`, which only the page imports,
 * and `client-graph.test.ts` fails if a client graph ever reaches it.
 */

/**
 * The quiet zone ISO/IEC 18004 requires around a symbol, in modules. Four, and it is not
 * decoration: a scanner needs the clear margin to find the finder patterns.
 */
export const QUIET_ZONE = 4;

/**
 * A square as rows of `"0"` and `"1"`, one character per module.
 *
 * A string per row rather than an array of booleans or of rects, because this is what travels in
 * the render payload: a 49-module symbol is 49 short strings, and a hand-written fixture reads as
 * the picture it is.
 */
export type QrMatrix = {
  readonly size: number;
  readonly rows: readonly string[];
};

/** One run of dark modules on one row, in module units, origin at the top left of the symbol. */
export type QrRect = {
  readonly x: number;
  readonly y: number;
  readonly width: number;
};

/**
 * The dark modules as one rect per horizontal run.
 *
 * A rect per module is some seven hundred elements for a symbol of this size; merging each row's
 * runs brings it to a couple of hundred and changes nothing about what is drawn. Every coordinate
 * is an integer in module units, so the markup is byte-identical wherever it is rendered and there
 * is nothing to round — unlike `arcDash`, which has to fix its precision because it returns a
 * float.
 */
export function qrRects(matrix: QrMatrix): readonly QrRect[] {
  const rects: QrRect[] = [];
  for (const [y, row] of matrix.rows.entries()) {
    let start: number | undefined;
    // One past the end on purpose: `row[row.length]` is not dark, which closes a run that reaches
    // the right edge without repeating the push below.
    for (let x = 0; x <= row.length; x += 1) {
      const dark = row[x] === "1";
      if (dark && start === undefined) {
        start = x;
      } else if (!dark && start !== undefined) {
        rects.push(Object.freeze({ x: start, y, width: x - start }));
        start = undefined;
      }
    }
  }
  return Object.freeze(rects);
}

/**
 * The `viewBox` of the symbol with its quiet zone.
 *
 * The origin is negative rather than the rects being shifted: the margin is then expressed in one
 * place, and module coordinates stay the matrix's own coordinates everywhere else.
 */
export function qrViewBox(matrix: QrMatrix): string {
  const span = matrix.size + QUIET_ZONE * 2;
  return `${String(-QUIET_ZONE)} ${String(-QUIET_ZONE)} ${String(span)} ${String(span)}`;
}
