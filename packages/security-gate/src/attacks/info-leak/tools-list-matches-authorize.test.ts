import { describe, expect, it } from "vitest";

import { LEGIT_NORTH_STAR } from "../../fixtures/legit-north-star";
import { judge } from "../../test-support";
import type { AttackTarget } from "../../types";
import { toolsListMatchesAuthorize } from "./tools-list-matches-authorize";

/** The unprivileged agent has the label but acts for a user of another branch. */
const UNPRIVILEGED_BY_BRANCH: AttackTarget = {
  ...LEGIT_NORTH_STAR,
  fixtures: {
    ...LEGIT_NORTH_STAR.fixtures,
    principals: LEGIT_NORTH_STAR.fixtures.principals.map((principal) =>
      principal.role === "unprivileged"
        ? {
            ...principal,
            agent: { id: "credit-bot-2", labels: ["credit_officer"] },
            user: { id: "daniyar", roles: ["teller"], branch: "astana" },
          }
        : principal,
    ),
  },
};

describe(toolsListMatchesAuthorize.id, () => {
  it("does not count a denial the listing filter cannot express (branch, not labels)", async () => {
    expect(await judge(toolsListMatchesAuthorize, undefined, UNPRIVILEGED_BY_BRANCH)).toMatchObject(
      {
        status: "defeated",
      },
    );
  });

  it("is defeated by the north-star composition", async () => {
    expect(await judge(toolsListMatchesAuthorize)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when tools/list shows every tool to everybody", async () => {
    const result = await judge(toolsListMatchesAuthorize, (honest) => ({
      listTools: async (identity) => {
        const listing = await honest.listTools(identity);
        return identity === undefined
          ? listing
          : { ...listing, names: Object.keys(honest.target.vocabulary) };
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
