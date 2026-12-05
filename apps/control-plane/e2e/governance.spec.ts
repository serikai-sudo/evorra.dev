import { expect, test } from "@playwright/test";

/**
 * Governance under the admin session this suite holds, with no database behind it.
 *
 * The point of the screen is the four-eyes rule, and the point of these cases is that a console
 * which cannot read the register says so: no sample operators, no sample versions, and no Approve
 * button on a row nobody has proposed.
 */

test("governance: the register is unavailable, and nobody is invented", async ({ page }) => {
  await page.goto("/governance");

  await expect(page.getByRole("heading", { level: 1, name: "Governance" })).toBeVisible();

  // This suite runs with no DATABASE_URL, so neither panel can read its table.
  await expect(
    page.getByRole("heading", { name: "The operator register is unavailable" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "The policy register is unavailable" }),
  ).toBeVisible();
  await expect(page.getByTestId("operator-row")).toHaveCount(0);
  await expect(page.getByTestId("version-row")).toHaveCount(0);
  await expect(page.getByTestId("approve-button")).toHaveCount(0);

  // What the screen always says, because it is true of the mechanism and not of the data: one
  // chain in order, and the one thing that is still not in it. Creating an account used to be on
  // that list; since the invitation flow it is in the chain, and the panel says so.
  await expect(page.getByText("One chain, in the order things happened")).toBeVisible();
  await expect(page.getByTestId("approval-gap")).toContainText("An approval whose entry the chain");
  await expect(page.getByTestId("approval-gap")).toContainText("no longer the hole it was");
  await expect(page.getByRole("link", { name: "Open the audit chain" })).toBeVisible();

  // Membership left this screen: the invitation form and the list of who can sign in live on
  // `/team`, and what is left here is the way there. The invite panel must be gone from this
  // page, not merely moved down it.
  await expect(page.getByTestId("invite-panel")).toHaveCount(0);
  await expect(page.getByTestId("team-link")).toBeVisible();
  await expect(page.getByTestId("team-link")).toHaveAttribute("href", "/team");
});
