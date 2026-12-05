import { describe, expect, it } from "vitest";

import { qrRects, qrViewBox, QUIET_ZONE, type QrMatrix } from "./qr-view";

/**
 * The geometry of a square, on matrices written out by hand. Pure, so every run, every edge and
 * the margin can be pinned without an encoder — and the round-trip then checks that this geometry
 * and the encoder agree about what was drawn.
 */

function matrix(...rows: readonly string[]): QrMatrix {
  return Object.freeze({ size: rows.length, rows: Object.freeze([...rows]) });
}

describe("the rectangles of a square", () => {
  it("merges each row's dark modules into one rect per run", () => {
    expect(qrRects(matrix("1100", "0110", "1010", "0000"))).toEqual([
      { x: 0, y: 0, width: 2 },
      { x: 1, y: 1, width: 2 },
      { x: 0, y: 2, width: 1 },
      { x: 2, y: 2, width: 1 },
    ]);
  });

  it("closes a run that reaches the right edge", () => {
    // The loop runs one past the end so the last run is pushed; an off-by-one here would drop the
    // right-hand column of every row, and a square missing a column does not decode.
    expect(qrRects(matrix("0011"))).toEqual([{ x: 2, y: 0, width: 2 }]);
    expect(qrRects(matrix("1111"))).toEqual([{ x: 0, y: 0, width: 4 }]);
    expect(qrRects(matrix("1"))).toEqual([{ x: 0, y: 0, width: 1 }]);
  });

  it("draws nothing for a row with nothing in it", () => {
    expect(qrRects(matrix("000", "000"))).toEqual([]);
    expect(qrRects(matrix())).toEqual([]);
  });

  it("treats anything that is not a one as light", () => {
    // The payload arrives as text. A character the server never writes is not a module.
    expect(qrRects(matrix("1x1"))).toEqual([
      { x: 0, y: 0, width: 1 },
      { x: 2, y: 0, width: 1 },
    ]);
  });

  it("covers every dark module exactly once and no light one", () => {
    const rows = ["10110", "01101", "11111", "00000", "10001"] as const;
    const covered = new Set<string>();
    for (const rect of qrRects(matrix(...rows))) {
      for (let x = rect.x; x < rect.x + rect.width; x += 1) {
        covered.add(`${String(rect.y)}:${String(x)}`);
      }
    }
    const dark = new Set<string>();
    for (const [y, row] of rows.entries()) {
      for (let x = 0; x < row.length; x += 1) {
        if (row[x] === "1") {
          dark.add(`${String(y)}:${String(x)}`);
        }
      }
    }
    expect([...covered].sort()).toEqual([...dark].sort());
    // Merging is the whole point: eleven modules here, fewer rects than that.
    expect(qrRects(matrix(...rows)).length).toBeLessThan(dark.size);
  });

  it("gives integer coordinates only, so the markup does not have to be rounded", () => {
    for (const rect of qrRects(matrix("1011", "1110", "0101"))) {
      for (const value of [rect.x, rect.y, rect.width]) {
        expect(Number.isInteger(value)).toBe(true);
      }
      expect(rect.width).toBeGreaterThan(0);
    }
  });

  it("is frozen and deterministic over ten reads", () => {
    const grid = matrix("1010", "0101", "1100", "0011");
    const first = qrRects(grid);
    expect(Object.isFrozen(first)).toBe(true);
    expect(first.every((rect) => Object.isFrozen(rect))).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(qrRects(grid))).toBe(JSON.stringify(first));
    }
  });
});

describe("the view box", () => {
  it("carries the quiet zone as a negative origin, so the rects keep module coordinates", () => {
    // Four modules on every side is what ISO/IEC 18004 asks for, and a scanner needs it to find
    // the finder patterns at all.
    expect(QUIET_ZONE).toBe(4);
    expect(qrViewBox(matrix("1"))).toBe("-4 -4 9 9");
    expect(qrViewBox({ size: 49, rows: [] })).toBe("-4 -4 57 57");
  });

  it("spans the symbol and both margins", () => {
    for (const size of [21, 25, 49, 177]) {
      const parts = qrViewBox({ size, rows: [] }).split(" ").map(Number);
      expect(parts).toEqual([
        -QUIET_ZONE,
        -QUIET_ZONE,
        size + QUIET_ZONE * 2,
        size + QUIET_ZONE * 2,
      ]);
    }
  });
});
