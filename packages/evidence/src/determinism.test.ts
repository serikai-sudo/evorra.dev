import { describe, expect, it } from "vitest";

import { exportPassport } from "./passport-file";
import { sealPassport } from "./seal";
import { FIXED_CLOCK, northStarInput, TEST_SIGNER } from "./test-support";

describe("determinism", () => {
  it("ten seals of one input, one clock and one key are byte-identical, as are their files", () => {
    const input = northStarInput();
    const texts = new Set<string>();
    const files = new Set<string>();
    for (let run = 0; run < 10; run += 1) {
      const result = sealPassport(input, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
      expect(result.ok).toBe(true);
      if (result.ok) {
        texts.add(JSON.stringify(result.passport));
        files.add(exportPassport(result.passport));
      }
    }
    expect(texts.size).toBe(1);
    expect(files.size).toBe(1);
  });

  it("does not depend on the key order of the input", () => {
    const input = northStarInput();
    const shuffled = {
      attacks: input.attacks,
      consistency: input.consistency,
      layers: {
        dataFlow: input.layers.dataFlow,
        network: input.layers.network,
        database: input.layers.database,
        cedar: input.layers.cedar,
      },
      ir: input.ir,
      requirement: input.requirement,
    };
    const first = sealPassport(input, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
    const second = sealPassport(shuffled, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
    if (!first.ok || !second.ok) {
      throw new Error("seal failed");
    }
    expect(second.passport.digests).toEqual(first.passport.digests);
    expect(second.passport.signature).toEqual(first.passport.signature);
    expect(exportPassport(second.passport)).toBe(exportPassport(first.passport));
  });
});
