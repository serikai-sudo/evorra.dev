import { expect, test } from "@playwright/test";

/**
 * What a visitor with no session sees. This project runs without the stored cookie on purpose,
 * so it is also the proof that the console is actually closed.
 */

test("/ is the public landing; no framework banner", async ({ page }) => {
  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  expect(response?.headers()["x-powered-by"]).toBeUndefined();

  await expect(
    page.getByRole("heading", { level: 1, name: "Prove it, do not promise it." }),
  ).toBeVisible();
  // A slab on a public page shows an example and has to say so: a visitor has no deployment to
  // verify, and a real verdict there would be a verdict about nothing.
  await expect(page.getByText("example output")).toBeVisible();
});

test("every console screen sends a visitor with no session to sign in", async ({ page }) => {
  for (const path of ["/policies", "/policies/new", "/activity", "/governance", "/agents"]) {
    await page.goto(path);
    await expect(page, path).toHaveURL(/\/signin$/);
  }
});

test("the sign in page asks for both factors in order", async ({ page }) => {
  await page.goto("/signin");
  await expect(page.getByRole("heading", { level: 1, name: "Sign in" })).toBeVisible();
  await expect(page.getByLabel("Work email")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue to two-factor" })).toBeVisible();
  // The second factor is a separate page, so the password form cannot be the whole login.
  await expect(page.getByLabel("Six digit code")).toHaveCount(0);
});
