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
  // chain in order, and the two things that are not in it.
  await expect(page.getByText("One chain, in the order things happened")).toBeVisible();
  await expect(page.getByTestId("creation-gap")).toContainText("Creating an account");
  await expect(page.getByTestId("creation-gap")).toContainText("an approval whose entry the chain");
  await expect(page.getByRole("link", { name: "Open the audit chain" })).toBeVisible();
});

test("governance: an admin may add a reader, and only a reader", async ({ page }) => {
  await page.goto("/governance");

  const panel = page.getByTestId("invite-panel");
  await expect(panel).toBeVisible();
  await expect(panel.getByLabel("Work email")).toBeVisible();
  // One role, and it is read-only. An approving account would hand whoever created it a second
  // pair of eyes, since they saw its password and this build has no way to change one.
  await expect(panel.getByRole("checkbox", { name: /reviewer/ })).toBeVisible();
  await expect(panel.getByRole("checkbox", { name: /operator/ })).toHaveCount(0);
  await expect(panel.getByRole("checkbox", { name: /admin/ })).toHaveCount(0);
  await expect(panel.getByTestId("reader-only")).toContainText("four eyes would mean one person");

  // A real attempt, on a deployment with no register, must come back saying nothing was created.
  await panel.getByLabel("Work email").fill("new.joiner@bank.example");
  await panel.getByTestId("invite-button").click();
  await expect(page.getByTestId("invite-problem")).toContainText("Nothing was created");
  await expect(page.getByTestId("invite-created")).toHaveCount(0);
});
