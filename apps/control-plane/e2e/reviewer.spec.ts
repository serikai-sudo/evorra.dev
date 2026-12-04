import { expect, test } from "@playwright/test";

/**
 * A reviewer may read the register and may not change it.
 *
 * This suite runs on a real reviewer session, signed by the same key as the admin one, because
 * the only way to see the role gate working is to hold the weaker role. The server action checks
 * the role again (`propose.test.ts`); what is checked here is that the screens never offer it.
 */

test("the navigation offers no screen that changes anything", async ({ page }) => {
  await page.goto("/policies");
  const nav = page.getByRole("navigation", { name: "Main" });
  for (const label of ["Policies", "Servers", "Evidence", "Activity", "Docs"]) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toBeVisible();
  }
  // Missing from the HTML, not disabled in it: a disabled item still tells a reviewer that a
  // governance screen exists, and is one devtools edit away from being pressed.
  for (const label of ["Agents", "Governance"]) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toHaveCount(0);
  }
  await expect(page.getByText("reviewer", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "+ New policy" })).toHaveCount(0);
});

test("the composer is not reachable by its URL either", async ({ page }) => {
  // A 403 inside the shell, not a bare 404: the screen exists, this role may not use it, and the
  // page says what the role can do instead of pretending the address is empty.
  const response = await page.goto("/policies/new");
  expect(response?.status()).toBe(403);
  await expect(
    page.getByRole("heading", { level: 1, name: "Operator access required" }),
  ).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await expect(page.getByTestId("propose-button")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Check and build" })).toHaveCount(0);
});

test("governance is not reachable by its URL either", async ({ page }) => {
  // A reviewer may read what was approved, on the policy screens. Who may approve, and the button
  // that does it, belong to an operator, and the action checks the role again on the server.
  const response = await page.goto("/governance");
  expect(response?.status()).toBe(403);
  await expect(
    page.getByRole("heading", { level: 1, name: "Operator access required" }),
  ).toBeVisible();
  await expect(page.getByTestId("approve-button")).toHaveCount(0);
  await expect(page.getByTestId("invite-panel")).toHaveCount(0);
});

test("the attacks of a version can be read, but not run", async ({ page }) => {
  // Every tab of a version is reviewer reading. Running the corpus spends seconds of CPU, so the
  // button is not in their HTML, and the action checks the role again on the server.
  const response = await page.goto("/policies/1/attacks");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByTestId("run-attacks")).toHaveCount(0);
});

test("the report can be read, but not produced", async ({ page }) => {
  // Reading, verifying and downloading a report is reviewer work. Producing one spends seconds of
  // CPU running real attacks, so the button is not in their HTML, and the action checks the role
  // again on the server.
  await page.goto("/evidence/credit-dossier");
  await expect(
    page.getByRole("heading", { level: 1, name: "Report for your regulator" }),
  ).toBeVisible();
  await expect(page.getByTestId("build-passport")).toHaveCount(0);
});
