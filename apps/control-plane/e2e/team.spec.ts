import { expect, test } from "@playwright/test";

/**
 * The team screen under the admin session this suite holds, with no database behind it.
 *
 * Membership moved here from governance, so these cases carry what that screen used to prove
 * about the invitation form, plus the two things this screen adds: a console that cannot read the
 * register says so four times over and invents nobody, and the controls that change who can sign
 * in — or who holds `admin` — are absent rather than present-and-refusing.
 */

test("team: four registers are unavailable, and nobody is invented", async ({ page }) => {
  const response = await page.goto("/team");
  expect(response?.status()).toBe(200);

  await expect(page.getByRole("heading", { level: 1, name: "Team" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

  // Four reads, four honest answers. This suite runs with no DATABASE_URL, so the words come
  // from the one component that owns them and name no environment variable.
  for (const heading of [
    "The operator register is unavailable",
    "The invitation list is unavailable",
    "The proposal list is unavailable",
    "The audit chain is unavailable",
  ]) {
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }
  await expect(page.getByText("No database is set up on this deployment")).not.toHaveCount(0);

  // Nothing is drawn from nothing: no member, no invitation, no entry, and no control on a row
  // that does not exist.
  for (const id of [
    "member-row",
    "open-invite-row",
    "account-event-row",
    "revoke-button",
    "deactivate-button",
    "role-change-row",
    "approve-role-button",
    "cancel-role-button",
  ]) {
    await expect(page.getByTestId(id)).toHaveCount(0);
  }
});

test("team: an admin invites by link, and admin is explained rather than offered", async ({
  page,
}) => {
  await page.goto("/team");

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

test("team: the promotion card asks nobody when the register is unreadable", async ({ page }) => {
  await page.goto("/team");

  // The card itself is always there: granting `admin` takes two admins, and that is true of this
  // deployment whether or not its register answers. What must not appear is a subject picker with
  // nobody in it, which would invite a press that cannot succeed, or a row of a proposal that was
  // never read.
  const panel = page.getByTestId("promotion-panel");
  await expect(panel).toBeVisible();
  await expect(
    panel.getByRole("heading", { name: "Granting admin needs two admins" }),
  ).toBeVisible();
  await expect(panel.getByTestId("promotion-no-register")).toContainText("see above");
  await expect(panel.getByTestId("propose-role-form")).toHaveCount(0);
  await expect(panel.getByTestId("role-change-row")).toHaveCount(0);
  await expect(panel.getByTestId("approve-role-button")).toHaveCount(0);
  await expect(panel.getByTestId("cancel-role-button")).toHaveCount(0);
  // A fourth read, a fourth honest answer, and no second copy of the members heading.
  await expect(
    page.getByRole("heading", { name: "The proposal list is unavailable" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "The operator register is unavailable" }),
  ).toHaveCount(1);

  // Promoting to `admin` from a row is not built: `reviewer` to `operator` is a different change
  // and this card is the only entry point there is.
  await expect(panel.getByRole("link")).toHaveCount(0);
});

test("team: the header offers the form rather than a second route", async ({ page }) => {
  await page.goto("/team");

  // The artboard's "Invite member" action is an in-page anchor: there is one invitation form in
  // the product and it is on this screen.
  const action = page.getByTestId("invite-anchor");
  await expect(action).toHaveAttribute("href", "#invite");
  await action.click();
  await expect(page.getByTestId("invite-panel")).toBeVisible();
  await expect(page).toHaveURL(/\/team#invite$/);
});
