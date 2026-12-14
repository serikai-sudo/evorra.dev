import { expect, test } from "@playwright/test";

/**
 * The admissions screen with the reviewer list unset, which is how this suite's server runs.
 *
 * The session here is an admin's, and it is still refused: the register belongs to the platform,
 * not to a workspace, so the workspace role alone opens nothing. An empty list is a screen nobody
 * may open — fail closed — and the navigation does not offer it.
 */

test("an admin who is not on the reviewer list gets a 403", async ({ page }) => {
  const response = await page.goto("/admissions");
  expect(response?.status()).toBe(403);
  await expect(
    page.getByRole("heading", { level: 1, name: "Admissions reviewers only" }),
  ).toBeVisible();
  await expect(page.getByTestId("admissions-queue")).toHaveCount(0);
});

test("the navigation does not offer the screen", async ({ page }) => {
  await page.goto("/policies");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Team", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Admissions", exact: true })).toHaveCount(0);
});
