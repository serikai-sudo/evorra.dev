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

  await page.goto("/team");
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

  // The square is drawn beside the two written forms, not instead of them: a phone camera is the
  // way nobody mistypes a key, and somebody without one still has the key and the link. It is one
  // `role="img"` with a name, and the name says where the key is in words rather than being it.
  const square = page.getByTestId("totp-qr");
  await expect(square).toBeVisible();
  await expect(square).toHaveAttribute("role", "img");
  await expect(square).toHaveAttribute("aria-label", /written out below/u);
  await expect(square.locator("rect").first()).toBeAttached();
  await expect(page.getByText(`otpauth://totp/evorra:`, { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy key" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy link" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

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
  // And not an admin: membership is not theirs. A 403 and not a hidden panel — an operator may
  // approve a policy version and still may not take a colleague's access away, so the boundary
  // names the role it wants rather than the group's "Operator access required".
  await expect(page.getByTestId("team-link")).toHaveCount(0);
  const team = await page.goto("/team");
  expect(team?.status()).toBe(403);
  await expect(
    page.getByRole("heading", { level: 1, name: "Admin access required" }),
  ).toBeVisible();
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
  await page.goto("/team");
  const panel = page.getByTestId("invite-panel");
  await panel.getByLabel("Work email").fill(INVITED_SUB);
  await panel.getByTestId("invite-button").click();
  await expect(page.getByTestId("invite-problem")).toContainText("already has an account");
  await expect(page.getByTestId("invite-created")).toHaveCount(0);
});

test("an admin withdraws an unused invitation, and the link stops working", async ({ page }) => {
  // The hole this closes: before `/team` an unused link could only be waited out, and its address
  // stayed uninvitable until `expires_at` — seven days by default.
  const WITHDRAWN = "withdrawn.joiner@bank.example";
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  // Wait for the sign in to land before asking for a gated screen: without this, the
  // navigation races the POST that sets the session cookie and `/team` answers 403.
  await expect(page).toHaveURL(/\/policies$/u);
  await page.goto("/team");

  const panel = page.getByTestId("invite-panel");
  await panel.getByLabel("Work email").fill(WITHDRAWN);
  await panel.getByRole("radio", { name: /Operator/ }).check();
  await panel.getByTestId("invite-button").click();
  const withdrawnLink = (await page.getByTestId("invite-link").innerText()).trim();

  // The invitation is on the list beside the form, and its row carries the way to withdraw it.
  const row = page.getByTestId("open-invite-row").filter({ hasText: WITHDRAWN });
  await expect(row).toHaveCount(1);
  await row.getByTestId("revoke-button").click();
  await expect(page.getByTestId("open-invite-row").filter({ hasText: WITHDRAWN })).toHaveCount(0);

  // The link is dead at once, with the same words as a link that never existed: the claim path
  // looks a token up among `pending` rows only, so there is nothing to tell apart.
  const response = await page.goto(withdrawnLink);
  expect(response?.status()).toBe(200);
  await expect(
    page.getByText("This invitation link is no longer valid or has expired.", { exact: true }),
  ).toBeVisible();
  await expect(page.locator("form")).toHaveCount(0);
  expect(await registerRow(WITHDRAWN)).toBeUndefined();

  // And the address is free again, which is the point: the partial unique index only reserves a
  // live invitation.
  await page.goto("/team");
  const again = page.getByTestId("invite-panel");
  await again.getByLabel("Work email").fill(WITHDRAWN);
  await again.getByTestId("invite-button").click();
  await expect(page.getByTestId("invite-created")).toContainText(WITHDRAWN);
  await expect(page.getByTestId("invite-problem")).toHaveCount(0);
});

test("an admin takes a member's access away, and the chain records who did it", async ({
  page,
}) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  // Wait for the sign in to land before asking for a gated screen: without this, the
  // navigation races the POST that sets the session cookie and `/team` answers 403.
  await expect(page).toHaveURL(/\/policies$/u);
  await page.goto("/team");

  // The operator this file created, listed as somebody who can sign in.
  const row = page.getByTestId("member-row").filter({ hasText: INVITED_SUB });
  await expect(row).toHaveCount(1);
  await expect(row.getByText("active", { exact: true })).toBeVisible();

  // Two presses, because this one cannot be undone by any screen in this build: there is no
  // `operator_reactivated` event type, so reactivation would be a rights change with no record.
  await row.getByTestId("deactivate-button").click();
  await row.getByTestId("deactivate-confirm").click();
  await expect(
    page
      .getByTestId("member-row")
      .filter({ hasText: INVITED_SUB })
      // Exact: the row now carries both the pill and the reason the control is gone from it
      // ("already deactivated"), and either alone would satisfy a substring match.
      .getByText("deactivated", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByTestId("member-row").filter({ hasText: INVITED_SUB }).getByTestId("member-blocked"),
  ).toContainText("already deactivated");

  const stored = await registerRow(INVITED_SUB);
  expect(stored?.active).toBe(false);

  // The row and its entry were one transaction, and the entry is in the same chain as the
  // invitation and the activation, which still verifies over all three.
  const trail = await auditTrail();
  expect(trail.valid).toBe(true);
  expect(trail.types.filter((type) => type === "operator_deactivated")).toHaveLength(1);
  expect(trail.types.indexOf("operator_deactivated")).toBeGreaterThan(
    trail.types.indexOf("operator_activated"),
  );

  // And the member's own secrets no longer open the console: `active` is checked at both factors.
  await signInWithPassword(page, INVITED_SUB, INVITED_PASSWORD);
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Those details did not match. Check them and try again.",
  );

  // The admin cannot do it to themselves: the control is not on their own row, because the only
  // screen that could switch them back on is this one.
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  // Wait for the sign in to land before asking for a gated screen: without this, the
  // navigation races the POST that sets the session cookie and `/team` answers 403.
  await expect(page).toHaveURL(/\/policies$/u);
  await page.goto("/team");
  const own = page.getByTestId("member-row").filter({ hasText: ADMIN_SUB });
  await expect(own.getByTestId("deactivate-button")).toHaveCount(0);
  await expect(own.getByTestId("member-blocked")).toContainText("your own account");
});

test("the account half of the chain is on the screen, newest first", async ({ page }) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  // Wait for the sign in to land before asking for a gated screen: without this, the
  // navigation races the POST that sets the session cookie and `/team` answers 403.
  await expect(page).toHaveURL(/\/policies$/u);
  await page.goto("/team");

  // Everything this file did to membership, read back out of the hash chain rather than from a
  // table the screen keeps for itself.
  // Exact text on each label, because `activated` is a substring of `deactivated` and a
  // substring match would let one entry stand in for the other.
  const rows = page.getByTestId("account-event-row");
  await expect(rows.first().getByText("deactivated", { exact: true })).toBeVisible();
  await expect(rows.getByText("invited", { exact: true }).first()).toBeVisible();
  await expect(rows.getByText("activated", { exact: true }).first()).toBeVisible();
  // Both sides of a change are named: who did it and whose account it was.
  await expect(rows.first()).toContainText(INVITED_SUB);
  await expect(rows.first()).toContainText(ADMIN_SUB);
});
