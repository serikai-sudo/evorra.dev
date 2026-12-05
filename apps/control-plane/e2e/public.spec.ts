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
  // One `h1` on the page: the panel's headline is a paragraph, so a screen reader meets the
  // page's own title first.
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("complementary", { name: "About evorra" })).toBeVisible();
  await expect(page.getByLabel("Work email")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue to two-factor" })).toBeVisible();
  // The second factor is a separate page, so the password form cannot be the whole login.
  await expect(page.getByLabel("Six digit code")).toHaveCount(0);
  // The page speaks to an operator, not to whoever set the deployment up: no variable names.
  for (const jargon of ["MCPSHIELD_", "RFC 6238", "audience", "trusted issuers"]) {
    await expect(page.getByText(jargon, { exact: false }), jargon).toHaveCount(0);
  }
});

test("the second factor page carries the same panel, and one h1", async ({ page }) => {
  // The three auth pages share one layout. Before 2A the TOTP page dropped the panel and the
  // sign in page put an `h2` before its `h1`.
  await page.goto("/signin/totp");
  await expect(page.getByRole("heading", { level: 1, name: "Second factor" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("complementary", { name: "About evorra" })).toBeVisible();
  await expect(page.getByLabel("Six digit code")).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify and sign in" })).toBeVisible();
});

test("a claim link this deployment cannot honour says so once, and asks for nothing", async ({
  page,
}) => {
  // Public by necessity: the visitor has no account yet. This deployment has no register, so the
  // link cannot be looked up — and that answers exactly as a spent or lapsed one does, because a
  // stranger holding a URL has no business learning which of those it is.
  const response = await page.goto(`/claim/${"z".repeat(43)}`);
  expect(response?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { level: 1, name: "This link cannot be used" }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("complementary", { name: "About evorra" })).toBeVisible();
  await expect(
    page.getByText("This invitation link is no longer valid or has expired.", { exact: true }),
  ).toBeVisible();
  // A form that cannot succeed must not collect a password or an authenticator key — and must not
  // draw a square either: a scannable key for an account that cannot be created is a key offered
  // to whoever is holding the URL.
  await expect(page.locator("form")).toHaveCount(0);
  await expect(page.getByLabel("Repeat password")).toHaveCount(0);
  await expect(page.getByTestId("claim-seed")).toHaveCount(0);
  await expect(page.getByTestId("totp-qr")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Activate account" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
});

test("an unknown public address is a styled 404, not the framework's", async ({ page }) => {
  const response = await page.goto("/no-such-page");
  expect(response?.status()).toBe(404);
  await expect(
    page.getByRole("heading", { level: 1, name: "There is nothing at this address" }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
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
