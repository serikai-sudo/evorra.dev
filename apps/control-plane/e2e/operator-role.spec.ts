import { expect, test } from "@playwright/test";

/**
 * An operator may approve a policy version and may still not change who holds `admin`.
 *
 * This is the distinction the group's own 403 page cannot make. It says "Operator access
 * required", which reads as satisfied to the session here — so the team screen carries its own
 * boundary, and this suite is the only place that shows the difference between the two rights
 * rather than asserting it in prose. The reviewer suite proves the weaker half; the admin project
 * is called `operator` and holds an admin's session, so neither of them can prove this one.
 */

test("governance is theirs, and the team register is not", async ({ page }) => {
  const governance = await page.goto("/governance");
  expect(governance?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1, name: "Governance" })).toBeVisible();

  const team = await page.goto("/team");
  expect(team?.status()).toBe(403);
  // Named for the role it wants. The group's boundary would say "Operator access required", which
  // this session satisfies, and the page would then read as a bug rather than as a boundary.
  await expect(
    page.getByRole("heading", { level: 1, name: "Admin access required" }),
  ).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});

test("the navigation offers governance and not the team screen", async ({ page }) => {
  await page.goto("/policies");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Governance", exact: true })).toBeVisible();
  // Missing from the HTML rather than disabled in it, as everywhere else on this shell.
  await expect(nav.getByRole("link", { name: "Team", exact: true })).toHaveCount(0);
  await expect(page.getByText("operator", { exact: true })).toBeVisible();
});

test("nothing that changes a role reaches an operator's HTML", async ({ page }) => {
  // The screen is admin-only, so this is belt and braces over the 403 above: if the gate ever
  // moved below a read, a control would appear here before a test of the writer noticed.
  await page.goto("/team");
  for (const id of [
    "promotion-panel",
    "propose-role-form",
    "propose-role-button",
    "role-change-row",
    "approve-role-button",
    "cancel-role-button",
    "invite-panel",
    "deactivate-button",
  ]) {
    await expect(page.getByTestId(id), id).toHaveCount(0);
  }
  // And the way to it is not offered on the screen they may read.
  await page.goto("/governance");
  await expect(page.getByTestId("team-link")).toHaveCount(0);
});
