import { expect, test, type Page } from "@playwright/test";

import {
  CREATE_FAILED,
  auditTrail,
  createRegister,
  dropRegister,
  fakeGoogle,
  GOOGLE_FAILED,
  grantSecondWorkspace,
  NEWCOMER_PASSWORD,
  NEWCOMER_SUB,
  OPERATOR_PASSWORD,
  OPERATOR_SEED,
  OPERATOR_SUB,
  registerRow,
  totpCodeFor,
  VISITOR_EMAIL,
  VISITOR_SUB,
} from "./fixture";

/**
 * The hosted demo end to end, against a real register: a visitor becomes a reviewer by email or
 * by Google and lands on the console without a second factor; the seeded operator keeps both
 * factors, cannot be signed in by Google, cannot be re-registered by email, and their row does not
 * change by a byte through all of it.
 *
 * Serial: the register is created once for the file and every test has its own browser context,
 * so no cookie carries from one test to the next.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
});

test.afterAll(async () => {
  await dropRegister();
});

async function setPersona(
  get: (url: string) => Promise<unknown>,
  email: string,
  verified = true,
): Promise<void> {
  const url = new URL("/__control", fakeGoogle());
  url.searchParams.set("email", email);
  url.searchParams.set("verified", verified ? "1" : "0");
  await get(url.toString());
}

async function signInWithPassword(page: Page, email: string, password: string): Promise<void> {
  await page.goto("/signin");
  // Hosted mode opens on the choice of door; the password form is one click in.
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel(/^Password/u).fill(password);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
}

test("the operator seeded by the register is a password account with a mandatory second factor", async () => {
  expect(await registerRow(OPERATOR_SUB)).toMatchObject({
    provider: "password",
    mfaRequired: true,
    hasSeed: true,
    roles: ["operator"],
    active: true,
  });
});

test("an email signup starts organization verification with a Strict identity cookie", async ({
  page,
  context,
}) => {
  await page.goto("/signin/signup");
  await page.getByLabel("Work email").fill("Newcomer@Demo.Example");
  await page.getByLabel("Password (12 or more characters)").fill(NEWCOMER_PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/signin\/organization$/u);

  const session = (await context.cookies()).find((cookie) => cookie.name === "evorra_session");
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite).toBe("Strict");
  expect(session?.path).toBe("/");
  expect((await context.cookies()).find((cookie) => cookie.name === "evorra_mfa")).toBeUndefined();

  expect(await registerRow(NEWCOMER_SUB)).toMatchObject({
    provider: "password",
    mfaRequired: false,
    hasSeed: false,
    roles: ["reviewer"],
    active: true,
  });
  await page.goto("/team");
  await expect(page.getByTestId("invite-panel")).toHaveCount(0);
  await expect(page).toHaveURL(/\/signin\/organization$/u);
});

test("the new account signs in with its password alone and never sees the code page", async ({
  page,
}) => {
  await signInWithPassword(page, NEWCOMER_SUB, NEWCOMER_PASSWORD);
  await expect(page).toHaveURL(/\/signin\/organization$/u);
  await expect(page.getByLabel("Six digit code")).toHaveCount(0);
});

test("a wrong password for the new account is refused with the operator sentence", async ({
  page,
}) => {
  await signInWithPassword(page, NEWCOMER_SUB, `${NEWCOMER_PASSWORD} nope`);
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Those details did not match. Check them and try again.",
  );
  await expect(page).toHaveURL(/\/signin$/u);
});

test("a sign up for an address the register holds is refused with one sentence", async ({
  page,
}) => {
  for (const email of [OPERATOR_SUB, NEWCOMER_SUB, OPERATOR_SUB.toUpperCase()]) {
    await page.goto("/signin/signup");
    await page.getByLabel("Work email").fill(email);
    await page.getByLabel("Password (12 or more characters)").fill("another long password");
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.getByTestId("sign-in-problem"), email).toHaveText(CREATE_FAILED);
    await expect(page, email).toHaveURL(/\/signin\/signup$/u);
  }
});

test("Google signs a visitor in for organization verification", async ({
  page,
  context,
  request,
}) => {
  await setPersona((url) => request.get(url), VISITOR_EMAIL);
  await page.goto("/signin");
  await page.getByTestId("google-sign-in").click();
  await expect(page).toHaveURL(/\/signin\/organization$/u);

  const cookies = await context.cookies();
  const session = cookies.find((cookie) => cookie.name === "evorra_session");
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite).toBe("Strict");
  expect(cookies.find((cookie) => cookie.name === "evorra_oauth")).toBeUndefined();

  expect(await registerRow(VISITOR_SUB)).toMatchObject({
    provider: "google",
    mfaRequired: false,
    hasSeed: false,
    passwordHash: "oauth:google",
    roles: ["reviewer"],
    active: true,
  });
  expect(await registerRow(VISITOR_EMAIL)).toBeUndefined();
});

test("a second Google sign in reads the same row back", async ({ page, request }) => {
  await setPersona((url) => request.get(url), VISITOR_SUB);
  await page.goto("/signin");
  await page.getByTestId("google-sign-in").click();
  await expect(page).toHaveURL(/\/signin\/organization$/u);
});

test("Google is refused for the operator's address, and the operator still needs the code", async ({
  page,
  context,
  request,
}) => {
  const before = await registerRow(OPERATOR_SUB);
  await setPersona((url) => request.get(url), OPERATOR_SUB);
  await page.goto("/signin");
  await page.getByTestId("google-sign-in").click();
  await expect(page).toHaveURL(/\/signin\?google=failed$/u);
  await expect(page.getByTestId("sign-in-problem")).toHaveText(GOOGLE_FAILED);
  expect(
    (await context.cookies()).find((cookie) => cookie.name === "evorra_session"),
  ).toBeUndefined();
  expect(await registerRow(OPERATOR_SUB)).toEqual(before);

  // The operator's own path is unchanged: password, then the code page, then the console.
  await signInWithPassword(page, OPERATOR_SUB, OPERATOR_PASSWORD);
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(OPERATOR_SEED, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/policies$/u);
});

test("Google is refused for an email account's address and for an unverified address", async ({
  page,
  request,
}) => {
  for (const [email, verified] of [
    [NEWCOMER_SUB, true],
    ["stranger@demo.example", false],
  ] as const) {
    await setPersona((url) => request.get(url), email, verified);
    await page.goto("/signin");
    await page.getByTestId("google-sign-in").click();
    await expect(page, email).toHaveURL(/\/signin\?google=failed$/u);
    await expect(page.getByTestId("sign-in-problem"), email).toHaveText(GOOGLE_FAILED);
  }
  expect(await registerRow("stranger@demo.example")).toBeUndefined();
  expect(await registerRow(NEWCOMER_SUB)).toMatchObject({
    provider: "password",
    mfaRequired: false,
  });
});

test("the password of a Google account is not a password", async ({ page }) => {
  await signInWithPassword(page, VISITOR_SUB, "oauth:google");
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Those details did not match. Check them and try again.",
  );
});

test("the same operator can switch between two companies with different permissions", async ({
  page,
}) => {
  await grantSecondWorkspace(OPERATOR_SUB);
  await signInWithPassword(page, OPERATOR_SUB, OPERATOR_PASSWORD);
  await page.getByLabel("Six digit code").fill(totpCodeFor(OPERATOR_SEED, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/signin\/workspaces$/u);
  await page.getByRole("button", { name: /Second company/u }).click();
  await expect(page).toHaveURL(/\/policies$/u);
  await expect(page.getByRole("link", { name: "Governance", exact: true })).toHaveCount(0);
  expect(await auditTrail("second")).toEqual({ types: ["operator_login"], valid: true });
  await page.getByRole("link", { name: /Workspace · Second company/u }).click();
  await page.getByRole("button", { name: /Test Bank/u }).click();
  await expect(page.getByRole("link", { name: "Governance", exact: true }).first()).toBeVisible();
});
