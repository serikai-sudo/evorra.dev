import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  auditTrail,
  createRegister,
  dropRegister,
  INVITED_PASSWORD,
  INVITED_SUB,
  registerRow,
  totpCodeFor,
} from "./fixture";

/**
 * The whole point of the invitation flow, end to end against a real register: the admin who adds
 * a member never learns either of that member's secrets, and the member's account appears in the
 * audit chain twice — invited, then activated.
 *
 * Before this flow the only way to create an operator was for an admin to type the first password
 * and read the authenticator key off the screen, which left them able to sign in as the person
 * they had just created. Two operators approving a policy version were then not necessarily two
 * people. These cases are the proof that they now are.
 *
 * Serial: the register is created once for the file, the link minted in one case is claimed in the
 * next, and every case has its own browser context, so no cookie carries between them.
 */

test.describe.configure({ mode: "serial" });

/** The one-time link, as the admin reads it off the screen. Never stored by the register. */
let link = "";
/** The authenticator key, as the invitee reads it off the claim page. */
let seed = "";

test.beforeAll(async () => {
  await createRegister();
});

test.afterAll(async () => {
  await dropRegister();
});

/**
 * A different client address for every sign in of this file.
 *
 * The console counts login attempts per forwarded address, ten to the minute, in the memory of the
 * one server this suite runs. Without this, the later cases in a file that signs in six times —
 * twice of them deliberately with the wrong secret — would be throttled rather than answered, and
 * the suite would be measuring the counter instead of the flow. Several colleagues signing in from
 * several addresses is also what actually happens.
 */
let clients = 0;

/** Hosted mode opens on the choice of door; the password form is one click in. */
async function signInWithPassword(page: Page, email: string, password: string): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.113.${String(clients)}` });
  await page.goto("/signin");
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel(/^Password/u).fill(password);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
}

async function signInFully(
  page: Page,
  email: string,
  password: string,
  secret: string,
): Promise<void> {
  await signInWithPassword(page, email, password);
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(secret, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
}

test("an admin invites an operator and is handed a one-time link, and nothing else", async ({
  page,
}) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  await expect(page).toHaveURL(/\/policies$/u);

  await page.goto("/governance");
  const panel = page.getByTestId("invite-panel");
  await panel.getByLabel("Work email").fill(INVITED_SUB);
  await panel.getByRole("radio", { name: /Operator/ }).check();
  await panel.getByTestId("invite-button").click();

  const created = page.getByTestId("invite-created");
  await expect(created).toBeVisible();
  await expect(created).toContainText(INVITED_SUB);
  await expect(created).toContainText("operator_invited");
  link = (await page.getByTestId("invite-link").innerText()).trim();
  expect(link).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/claim\/[A-Za-z0-9_-]{43}$/u);

  // What the admin is not given: no password, no authenticator key, and no second copy of the
  // link — the register keeps only its hash, so a reload cannot produce it again.
  await expect(created).not.toContainText("base32");
  await page.reload();
  await expect(page.getByTestId("invite-created")).toHaveCount(0);
  await expect(page.getByTestId("invite-link")).toHaveCount(0);

  // The row is not an account yet: nobody can sign in as the invitee.
  expect(await registerRow(INVITED_SUB)).toBeUndefined();
  expect((await auditTrail()).types).toContain("operator_invited");
});

test("the invitee sets their own password and enrols their own key from the link", async ({
  page,
}) => {
  // A clean context: the admin's session is not carried here, and none is needed. The claim page
  // sits outside the console's route group precisely because the visitor has no account yet.
  const response = await page.goto(link);
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1, name: "Set up your account" })).toBeVisible();
  // Which account is being created, and what it will be able to do.
  await expect(page.getByText(INVITED_SUB, { exact: true })).toBeVisible();
  await expect(page.getByText("Operator", { exact: true })).toBeVisible();

  seed = (await page.getByTestId("claim-seed").innerText()).replace(/\s+/gu, "");
  expect(seed).toMatch(/^[A-Z2-7]{32}$/u);
  // Their own key, not the admin's and not another invitation's.
  expect(seed).not.toBe(ADMIN_SEED);

  await page.getByLabel(/^Password/u).fill(INVITED_PASSWORD);
  await page.getByLabel("Repeat password").fill(INVITED_PASSWORD);
  await page.getByLabel("Six digit code").fill(totpCodeFor(seed, Date.now()));
  await page.getByTestId("claim-button").click();

  // The door, with the one sentence that says the account is ready.
  await expect(page).toHaveURL(/\/signin\?claimed=1$/u);
  await expect(page.getByTestId("claimed-notice")).toContainText(
    "Sign in with the password you just chose",
  );

  expect(await registerRow(INVITED_SUB)).toMatchObject({
    provider: "password",
    mfaRequired: true,
    hasSeed: true,
    roles: ["operator"],
    active: true,
  });
});

test("the two presses are in the chain, in order, and the chain verifies", async () => {
  const trail = await auditTrail();
  const invited = trail.types.indexOf("operator_invited");
  const activated = trail.types.indexOf("operator_activated");
  expect(invited).toBeGreaterThan(-1);
  expect(activated).toBeGreaterThan(invited);
  // One chain for the admin's logins, the invitation and the activation, in the order they
  // happened — and the real verifier recomputes every hash in it.
  expect(trail.valid).toBe(true);
  expect(trail.types.filter((type) => type === "operator_activated")).toHaveLength(1);
});

test("the new operator signs in with the two secrets only they know", async ({ page }) => {
  await signInFully(page, INVITED_SUB, INVITED_PASSWORD, seed);
  await expect(page).toHaveURL(/\/policies$/u);
  // An operator, so the policy register is theirs to propose into.
  const governance = await page.goto("/governance");
  expect(governance?.status()).toBe(200);
  // And not an admin: inviting is not theirs.
  await expect(page.getByTestId("invite-panel")).toHaveCount(0);
});

test("the admin's password does not open the new account, and the key is not shared", async ({
  page,
}) => {
  await signInWithPassword(page, INVITED_SUB, ADMIN_PASSWORD);
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Those details did not match. Check them and try again.",
  );
  // The second factor is the invitee's own: the admin's code does not pass for their account.
  await signInWithPassword(page, INVITED_SUB, INVITED_PASSWORD);
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(ADMIN_SEED, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Those details did not match. Check them and try again.",
  );
});

test("the link works once: opening it again says so and asks for nothing", async ({ page }) => {
  const response = await page.goto(link);
  expect(response?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { level: 1, name: "This link cannot be used" }),
  ).toBeVisible();
  await expect(
    page.getByText("This invitation link is no longer valid or has expired.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByTestId("claim-seed")).toHaveCount(0);
  await expect(page.locator("form")).toHaveCount(0);
  // And it created nothing a second time.
  expect((await auditTrail()).types.filter((type) => type === "operator_activated")).toHaveLength(
    1,
  );
});

test("an invitation for an address the register now holds is refused", async ({ page }) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  await expect(page).toHaveURL(/\/policies$/u);
  await page.goto("/governance");
  const panel = page.getByTestId("invite-panel");
  await panel.getByLabel("Work email").fill(INVITED_SUB);
  await panel.getByTestId("invite-button").click();
  await expect(page.getByTestId("invite-problem")).toContainText("already has an account");
  await expect(page.getByTestId("invite-created")).toHaveCount(0);
});
