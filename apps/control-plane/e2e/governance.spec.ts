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
});

test("governance: an admin invites by link, and admin is explained rather than offered", async ({
  page,
}) => {
  await page.goto("/governance");

  const panel = page.getByTestId("invite-panel");
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Invite a member" })).toBeVisible();
  await expect(panel.getByLabel("Work email")).toBeVisible();
  // The admin picks a role and nothing else: no password box and no authenticator key on this
  // screen, because the two secrets of the new account are chosen by the person who will use it.
  await expect(panel.getByLabel("Password")).toHaveCount(0);
  await expect(panel.getByText("base32")).toHaveCount(0);

  // Two roles are offered. `admin` is explained with no control at all, so there is no DOM path
  // by which the value could be submitted even from a console.
  await expect(panel.getByRole("radio", { name: /Reviewer/ })).toBeChecked();
  await expect(panel.getByRole("radio", { name: /Operator/ })).toBeVisible();
  await expect(panel.getByRole("radio", { name: /Admin/ })).toHaveCount(0);
  await expect(panel.getByTestId("admin-not-invitable")).toContainText("Not invited directly");
  await expect(panel.locator('input[name="role"]')).toHaveCount(2);
  await expect(panel.locator('input[name="role"][value="admin"]')).toHaveCount(0);

  // A real attempt, on a deployment with no register, must come back saying nothing was created
  // — and must not print a link to a claim page that could not be honoured.
  await panel.getByLabel("Work email").fill("new.joiner@bank.example");
  await panel.getByRole("radio", { name: /Operator/ }).check();
  await panel.getByTestId("invite-button").click();
  await expect(page.getByTestId("invite-problem")).toContainText("Nothing was created");
  await expect(page.getByTestId("invite-created")).toHaveCount(0);
  await expect(page.getByTestId("invite-link")).toHaveCount(0);
});
