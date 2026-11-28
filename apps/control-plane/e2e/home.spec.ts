import { expect, test } from "@playwright/test";

test("/ is the public landing; no framework banner", async ({ page }) => {
  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  expect(response?.headers()["x-powered-by"]).toBeUndefined();
  await expect(page).toHaveURL(/\/$/);

  await expect(
    page.getByRole("heading", { level: 1, name: "Prove it, do not promise it." }),
  ).toBeVisible();
  // The slab on a public page shows an example, and has to say so: a visitor has no deployment
  // to verify, and a real verdict here would be a verdict about nothing.
  await expect(page.getByText("example output")).toBeVisible();
});

test("every protected screen is framed by the same navigation", async ({ page }) => {
  await page.goto("/policies");
  const nav = page.getByRole("navigation", { name: "Main" });
  for (const label of ["Policies", "Servers", "Evidence", "Activity", "Docs"]) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toBeVisible();
  }
  // Governance and Agents need a role, and nobody is signed in yet, so they are not in the HTML.
  await expect(nav.getByRole("link", { name: "Governance" })).toHaveCount(0);
  await expect(nav.getByRole("link", { name: "Agents" })).toHaveCount(0);
  await expect(page.getByText("Not signed in")).toBeVisible();

  await nav.getByRole("link", { name: "Activity", exact: true }).click();
  await expect(page).toHaveURL(/\/activity$/);
});

test("policies: title, four policy cards, demo notice and a healthy API", async ({ page }) => {
  await page.goto("/policies");

  await expect(page.getByRole("heading", { level: 1, name: "Policies" })).toBeVisible();
  const cards = page.getByTestId("policy-card");
  await expect(cards).toHaveCount(4);
  await expect(cards.nth(0)).toContainText("Credit dossier · branch officers");
  await expect(cards.nth(0)).toContainText("14,392");
  await expect(cards.nth(3)).toHaveAttribute("data-status", "blocked");

  await expect(page.getByTestId("demo-notice")).toBeVisible();
  const indicator = page.getByTestId("health-indicator");
  await expect(indicator).toHaveAttribute("data-status", "ok");
  await expect(indicator).toHaveText("API: ok");
});

test("write a policy: vocabulary, then a real check that stops all 20 attacks", async ({
  page,
}) => {
  await page.goto("/policies/new");

  await expect(page.getByRole("heading", { level: 1, name: "Write a policy" })).toBeVisible();
  const vocabulary = page.getByRole("complementary", { name: "Your vocabulary" });
  await expect(vocabulary).toContainText("Read credit dossier (credit-dossier-read)");
  await expect(vocabulary).toContainText("Branches · 42");

  // No verdict is shown before a check has run.
  await expect(page.getByText("All 20 stopped")).toHaveCount(0);

  await page.getByRole("button", { name: "Check and build" }).click();
  await expect(page.getByText("All 20 stopped")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("rule-card")).toHaveCount(3);
  await expect(page.getByTestId("attack-tile")).toHaveCount(6);
  await expect(page.getByText("4 of 4 attempts stopped")).toHaveCount(2);
  await expect(page.getByRole("button", { name: /Deploy this policy/ })).toBeVisible();
});

test("live server: title, live table of seven decisions, audit card", async ({ page }) => {
  await page.goto("/servers/credit-dossier");

  await expect(page.getByRole("heading", { level: 1, name: "Credit dossier" })).toBeVisible();
  const table = page.getByRole("table", { name: "Who's using it right now" });
  await expect(table.locator("[data-decision]")).toHaveCount(7);
  await expect(table.locator('[data-decision="blocked"]')).toHaveCount(2);
  await expect(page.getByTestId("audit-card")).toContainText("8f3a2c91…e7bd4091");

  await page.getByRole("button", { name: "Pause the feed" }).click();
  await expect(page.getByRole("button", { name: "Resume the feed" })).toBeVisible();
});

test("report for the regulator: title and six documents", async ({ page }) => {
  await page.goto("/evidence/credit-dossier");

  await expect(
    page.getByRole("heading", { level: 1, name: "Report for your regulator" }),
  ).toBeVisible();
  await expect(page.getByTestId("evidence-file")).toHaveCount(6);
});

test("unknown or malformed ids are 404", async ({ page }) => {
  for (const path of ["/servers/nope", "/evidence/nope", "/servers/Credit%20Dossier"]) {
    const response = await page.goto(path);
    expect(response?.status(), path).toBe(404);
  }
});
