import { expect, test } from "@playwright/test";

test("home page renders the title and a healthy API indicator", async ({ page }) => {
  const response = await page.goto("/");

  expect(response?.status()).toBe(200);
  expect(response?.headers()["x-powered-by"]).toBeUndefined();

  await expect(
    page.getByRole("heading", { level: 1, name: "mcpshield.dev — control plane" }),
  ).toBeVisible();

  const indicator = page.getByTestId("health-indicator");
  await expect(indicator).toHaveAttribute("data-status", "ok");
  await expect(indicator).toHaveText("API: ok");
});
