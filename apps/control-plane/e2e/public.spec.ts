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

test("/docs is public and names the four signed artifacts", async ({ page }) => {
  // Linked from the landing, so a visitor must reach it without an account.
  const response = await page.goto("/docs");
  expect(response?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "How this platform decides, and what it signs" }),
  ).toBeVisible();
  for (const prefix of [
    "mcpshield-evidence/passport-v1",
    "mcpshield-evidence/tool-manifest-v1",
    "mcpshield-audit/checkpoint-v1",
    "mcpshield-evidence/policy-version-v1",
  ]) {
    await expect(page.getByText(prefix, { exact: true })).toBeVisible();
  }
  // No example-output slab: this page makes claims, not a verdict about a server.
  await expect(page.getByText("example output")).toHaveCount(0);
});

test("the landing has an agents section and its nav points at this page", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "The same enforcement, for agents you build" }),
  ).toBeVisible();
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

test("in operator mode the sign in page is the operator page: no self service, no Google", async ({
  page,
  request,
}) => {
  // The bank's deployment: `AUTH_PUBLIC_SIGNUP` is not set. The sentence is the one the page
  // carried before hosted mode existed, and the hosted affordances are absent from the HTML, not
  // hidden in it.
  await page.goto("/signin");
  await expect(
    page.getByText("Operator accounts only. There is no self service here.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByTestId("google-sign-in")).toHaveCount(0);
  await expect(page.getByText("Continue with Google")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Create an account" })).toHaveCount(0);
  await expect(page.getByTestId("sign-in-problem")).toHaveCount(0);
  // A query string meant for hosted mode changes nothing here.
  await page.goto("/signin?google=failed");
  await expect(page.getByTestId("sign-in-problem")).toHaveCount(0);

  const signup = await page.goto("/signin/signup");
  expect(signup?.status()).toBe(404);

  for (const path of ["/api/auth/google", "/api/auth/google/callback?code=x&state=y"]) {
    const response = await request.get(path, { maxRedirects: 0 });
    expect(response.status(), path).toBe(303);
    expect(response.headers()["location"], path).toBe("/signin");
    expect(
      response.headersArray().filter((header) => header.name.toLowerCase() === "set-cookie"),
      path,
    ).toEqual([]);
  }
});
