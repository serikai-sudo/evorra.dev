import { expect, test } from "@playwright/test";

/**
 * The public status page, seen by a visitor with no session on a deployment with no database and
 * no operator key. Whatever is in the address, the page answers 200 with the one card that says
 * the link opens nothing, and shows nothing else: no reference, no workspace, no progress.
 */

const NOT_A_TOKEN = [
  "garbage",
  "eyJhcHBsaWNhdGlvbklkIjoiYXBwXzdGazNSYjl4UTJtMFRkNUxwOFdxMUEifQ.c2lnbmF0dXJl",
  "a.b.c",
];

for (const token of NOT_A_TOKEN) {
  test(`/apply/status/${token.slice(0, 12)}… opens no application`, async ({ page }) => {
    const response = await page.goto(`/apply/status/${token}`);
    expect(response?.status()).toBe(200);

    const heading = page.getByRole("heading", { level: 1 });
    await expect(heading).toHaveCount(1);
    await expect(heading).toHaveText("This link does not open an application");
    await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "invalid");

    await expect(page.getByTestId("status-reference")).toHaveCount(0);
    await expect(page.getByTestId("status-workspace")).toHaveCount(0);
    await expect(page.getByTestId("status-steps")).toHaveCount(0);
    await expect(page.locator("form")).toHaveCount(0);
    await expect(page.locator("body")).not.toContainText("app_");
  });
}
