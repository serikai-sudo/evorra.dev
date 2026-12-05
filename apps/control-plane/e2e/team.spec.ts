import { expect, test } from "@playwright/test";

/**
 * The team screen under the admin session this suite holds, with no database behind it.
 *
 * Membership moved here from governance, so these cases carry what that screen used to prove
 * about the invitation form, plus the two things this screen adds: a console that cannot read the
 * register says so three times over and invents nobody, and the controls that change who can sign
 * in are absent rather than present-and-refusing.
 */

test("team: three registers are unavailable, and nobody is invented", async ({ page }) => {
  const response = await page.goto("/team");
  expect(response?.status()).toBe(200);

  await expect(page.getByRole("heading", { level: 1, name: "Team" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

  // Three reads, three honest answers. This suite runs with no DATABASE_URL, so the words come
  // from the one component that owns them and name no environment variable.
  for (const heading of [
    "The operator register is unavailable",
    "The invitation list is unavailable",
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

test("team: the promotion card explains the gap and links nowhere", async ({ page }) => {
  await page.goto("/team");

  // Promoting somebody to `admin` is a four-eyes change that is not built yet. The card says so
  // in words; what it must not do is offer a control or a link to an address that does not exist,
  // which would be the screen claiming a capability the register has no writer for.
  const planned = page.getByTestId("promotion-planned");
  await expect(planned).toBeVisible();
  await expect(planned.getByRole("link")).toHaveCount(0);
  await expect(planned.getByRole("button")).toHaveCount(0);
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
