import { totpEnrollmentUri } from "@mcpshield/identity";
import jsQR from "jsqr";
import { describe, expect, it } from "vitest";

import { CLAIM_ISSUER } from "./claim-view";
import { encodeQrMatrix } from "./qr-encode";
import { qrRects, qrViewBox, type QrMatrix } from "./qr-view";

/**
 * The point of this step: a square that encodes something other than the link it claims to is
 * worse than no square, because the invitee enrols a key that can never match and finds that out
 * at the sixth digit. So the drawn square is rasterised and read back by a scanner this repo did
 * not write — jsQR, a devDependency that never ships — and it has to give back the exact URI.
 *
 * The pixels are painted from `qrRects` and `qrViewBox`, not from the matrix. That puts the run
 * merging and the quiet zone under test too: an off-by-one on a run, or a margin of the wrong
 * size, stops a real scanner reading the square and so stops these cases passing.
 */

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/** How many pixels a module becomes. A scanner needs more than one to find an edge. */
const SCALE = 5;

const WHITE = 255;
const BLACK = 0;

/** The RGBA buffer a camera would have produced, painted from what the component draws. */
function paintMatrix(matrix: QrMatrix): {
  readonly pixels: Uint8ClampedArray;
  readonly side: number;
} {
  const box = qrViewBox(matrix).split(" ").map(Number);
  const [minX, minY, width, height] = box;
  if (minX === undefined || minY === undefined || width === undefined || height === undefined) {
    throw new Error("the view box is not four numbers");
  }
  expect(width).toBe(height);
  const side = width * SCALE;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(WHITE);
  for (const rect of qrRects(matrix)) {
    for (let moduleX = rect.x; moduleX < rect.x + rect.width; moduleX += 1) {
      for (let dy = 0; dy < SCALE; dy += 1) {
        for (let dx = 0; dx < SCALE; dx += 1) {
          const px = (moduleX - minX) * SCALE + dx;
          const py = (rect.y - minY) * SCALE + dy;
          const at = (py * side + px) * 4;
          pixels[at] = BLACK;
          pixels[at + 1] = BLACK;
          pixels[at + 2] = BLACK;
        }
      }
    }
  }
  return { pixels, side };
}

function matrixFor(uri: string): QrMatrix {
  const matrix = encodeQrMatrix(uri);
  if (matrix === undefined) {
    throw new Error("the encoder refused a URI this test expects it to draw");
  }
  return matrix;
}

function readBack(matrix: QrMatrix): string | undefined {
  const { pixels, side } = paintMatrix(matrix);
  return jsQR(pixels, side, side)?.data;
}

function decode(uri: string): string | undefined {
  return readBack(matrixFor(uri));
}

/** The same square with `rows` rewritten, so damage can be painted the way the component would. */
function damaged(matrix: QrMatrix, rewrite: (row: string, y: number) => string): QrMatrix {
  return { size: matrix.size, rows: matrix.rows.map((row, y) => rewrite(row, y)) };
}

/** The URI the page really builds, from the helper that really builds it. */
function claimUri(account: string): string {
  return totpEnrollmentUri({ issuer: CLAIM_ISSUER, account, secretBase32: SEED });
}

const CASES: readonly (readonly [string, string])[] = [
  ["the address the claim page sees", claimUri("new.joiner@bank.example")],
  [
    "an address at the length the register allows",
    claimUri(`${"a.very.long.name".repeat(15)}@bank.example`),
  ],
  ["a short address", claimUri("a@b.example")],
  [
    "the fixture the view model's cases use",
    `otpauth://totp/evorra:new.joiner%40bank.example?secret=${SEED}&issuer=evorra&algorithm=SHA1&digits=6&period=30`,
  ],
];

describe("a drawn square, read back by a scanner", () => {
  for (const [name, uri] of CASES) {
    it(`gives back exactly the link it was given: ${name}`, () => {
      expect(decode(uri)).toBe(uri);
    });
  }

  it("carries the secret and the issuer the authenticator needs", () => {
    // Not just any string survived the trip: what came back is a usable enrolment URI.
    const decoded = decode(claimUri("new.joiner@bank.example"));
    expect(decoded).toContain(`secret=${SEED}`);
    expect(decoded).toContain("issuer=evorra");
    expect(decoded).toContain("period=30");
  });

  it("does not read one link out of another link's square", () => {
    // Without this the cases above would pass for a decoder that echoed its input.
    const [first, second] = [claimUri("one@bank.example"), claimUri("two@bank.example")];
    expect(decode(first)).not.toBe(second);
    expect(decode(second)).not.toBe(first);
  });

  it("reads nothing out of a buffer that is not a square", () => {
    const side = 57 * SCALE;
    for (const fill of [BLACK, WHITE]) {
      expect(jsQR(new Uint8ClampedArray(side * side * 4).fill(fill), side, side)).toBeNull();
    }
  });

  it("stops reading when every module is shifted by one", () => {
    // The runs and the margin are part of what is being checked, not just the encoder: a square
    // whose every row has slid sideways is still a well-formed picture and is not this symbol.
    const uri = claimUri("new.joiner@bank.example");
    const shifted = damaged(matrixFor(uri), (row) => `0${row.slice(0, -1)}`);
    expect(readBack(shifted)).not.toBe(uri);
  });

  it("survives one damaged module, which is what the error correction is there for", () => {
    // Measured, not assumed: at level M a single flipped module is repaired and the link comes
    // back exactly. It is worth stating, because it is also the reason a one-module mutation of
    // the encoder does not fail these cases — the case below is the one that does.
    const uri = claimUri("new.joiner@bank.example");
    const scratched = damaged(matrixFor(uri), (row, y) =>
      y === 10 ? `${row.startsWith("1") ? "0" : "1"}${row.slice(1)}` : row,
    );
    expect(readBack(scratched)).toBe(uri);
  });

  it("stops reading when the damage is past what the error correction can repair", () => {
    // Twenty rows inverted. Level M recovers about a seventh of the codewords, and this is well
    // beyond that, so a scanner gives back something other than the link or nothing at all.
    const uri = claimUri("new.joiner@bank.example");
    const wrecked = damaged(matrixFor(uri), (row, y) =>
      y >= 10 && y < 30 ? row.replace(/[01]/gu, (cell) => (cell === "1" ? "0" : "1")) : row,
    );
    expect(readBack(wrecked)).not.toBe(uri);
  });
});
