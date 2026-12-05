import { expect, test } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  createRegister,
  dropRegister,
  totpCodeFor,
} from "./fixture";

test.beforeAll(createRegister);
test.afterAll(dropRegister);

test("verified organization gets a private workspace and its first administrator", async ({
  page,
  browser,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/signin/signup");
  await page.getByLabel("Work email").fill("founder@organization.example");
  await page.getByLabel("Password (12 or more characters)").fill("organization applicant password");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/signin\/organization$/u);
  await page.getByLabel("Registered organization name").fill("Organization Test");
  await page.getByLabel("Country of registration").fill("KZ");
  await page.getByLabel("Business registration number").fill("100000000010");
  await page.getByRole("button", { name: "Submit for verification" }).click();
  await expect(page.getByRole("status")).toContainText("awaiting review");
  const confirmation = await page.locator("code").innerText();

  const reviewer = await browser.newPage({ baseURL: new URL(page.url()).origin });
  try {
    await reviewer.goto("/signin");
    await reviewer.getByRole("button", { name: "Sign in with email" }).click();
    await reviewer.getByLabel("Work email").fill(ADMIN_SUB);
    await reviewer.getByLabel(/^Password/u).fill(ADMIN_PASSWORD);
    await reviewer.getByRole("button", { name: "Continue to two-factor" }).click();
    await reviewer.getByLabel("Six digit code").fill(totpCodeFor(ADMIN_SEED, Date.now()));
    await reviewer.getByRole("button", { name: "Verify and sign in" }).click();
    await expect(reviewer).not.toHaveURL(/\/signin\/totp/u);
    await reviewer.goto("/signin/organization/review");
    const application = reviewer.locator("section").filter({ hasText: "Organization Test" });
    await application.getByLabel("Applicant confirmation code").fill(confirmation);
    await application.getByRole("button", { name: "Approve", exact: true }).click();
    await expect(reviewer.getByRole("status")).toHaveText("Application approved.");
  } finally {
    await reviewer.close();
  }

  await page.reload();
  await page.getByRole("link", { name: "Open workspace" }).click();
  await page.getByRole("button", { name: /admin/u }).click();
  await expect(page).toHaveURL(/\/policies$/u);
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Team" }).click();
  await expect(
    page.getByTestId("member-row").filter({ hasText: "founder@organization.example" }),
  ).toBeVisible();
  await expect(page.getByTestId("member-row")).toHaveCount(1);
});
