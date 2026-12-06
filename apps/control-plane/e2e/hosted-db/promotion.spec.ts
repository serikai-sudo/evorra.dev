import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  auditTrail,
  createRegister,
  dropRegister,
  OPERATOR_PASSWORD,
  OPERATOR_SEED,
  OPERATOR_SUB,
  proposals,
  registerRow,
  memberRow,
  SECOND_ADMIN_PASSWORD,
  SECOND_ADMIN_SEED,
  SECOND_ADMIN_SUB,
  seedSecondAdmin,
  totpCodeFor,
} from "./fixture";

/**
 * Granting `admin`, end to end against a real register: one admin proposes it, a **second** admin
 * approves, and only then does anybody's `roles` move.
 *
 * Before this, `admin` could not be created from the console at all — an invitation's CHECK admits
 * only reviewer and operator, and the guard on `operator_accounts` raised on any UPDATE naming
 * `roles`. Apart from the admin seeded by whoever installed the deployment there were no admins
 * and no way to make one, which left the four-eyes rule on policy versions resting on a second
 * admin that could not come into existence. These cases are the proof that it now can, and that
 * it still takes two people.
 *
 * Serial: the register is created once for the file, the proposal made in one case is decided in
 * the next, and every case has its own browser context, so no cookie carries between them.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
  await seedSecondAdmin();
});

test.afterAll(async () => {
  await dropRegister();
});

/** A different client address per sign in, for the reason `onboarding.spec.ts` sets out. */
let clients = 0;

async function signInFully(
  page: Page,
  email: string,
  password: string,
  secret: string,
): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.114.${String(clients)}` });
  await page.goto("/signin");
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel(/^Password/u).fill(password);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(secret, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/policies$/u);
}

test("an admin proposes admin for an operator, and cannot approve their own proposal", async ({
  page,
}) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  await page.goto("/team");

  const panel = page.getByTestId("promotion-panel");
  await expect(panel).toBeVisible();
  await panel.getByLabel("Member").selectOption(OPERATOR_SUB);
  await panel.getByRole("radio", { name: /Grant admin/ }).check();
  await panel.getByTestId("propose-role-button").click();

  await expect(page.getByTestId("propose-role-created")).toContainText(OPERATOR_SUB);
  // Proposed, not done: the register holds the transition and the account still holds its role.
  expect(await proposals()).toEqual([
    {
      subjectSub: OPERATOR_SUB,
      proposerSub: ADMIN_SUB,
      state: "pending",
      approverSub: null,
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
    },
  ]);
  expect((await memberRow(OPERATOR_SUB))?.roles).toEqual(["operator"]);

  // The row is on the screen, and it offers this admin no Approve at all — absent from their
  // HTML, not present and refusing, because four eyes means two people.
  const row = page.getByTestId("role-change-row");
  await expect(row).toHaveCount(1);
  await expect(row).toHaveAttribute("data-grants-admin", "true");
  await expect(row).toContainText(OPERATOR_SUB);
  await expect(row).toContainText("operator → admin, operator");
  await expect(row.getByTestId("approve-role-button")).toHaveCount(0);
  await expect(row.getByTestId("approve-role-confirm")).toHaveCount(0);
  await expect(row.getByTestId("proposal-blocked")).toContainText("a second admin approves it");
  // The proposer may take it back, which is why withdrawal is a separate column in the register.
  await expect(row.getByTestId("cancel-role-button")).toBeVisible();

  // And a second proposal about the same person is refused while the first is live.
  await panel.getByLabel("Member").selectOption(OPERATOR_SUB);
  await panel.getByTestId("propose-role-button").click();
  await expect(page.getByTestId("propose-role-problem")).toContainText("already waiting");
  expect(await proposals()).toHaveLength(1);

  // Nothing about a proposal reaches the audit chain: no event kind exists for making one, and
  // this feature states that as a limit rather than inventing one.
  expect((await auditTrail()).types).not.toContain("role_changed");
});

test("the second admin approves it, and the chain records the change", async ({ page }) => {
  await signInFully(page, SECOND_ADMIN_SUB, SECOND_ADMIN_PASSWORD, SECOND_ADMIN_SEED);
  await page.goto("/team");

  const row = page.getByTestId("role-change-row");
  await expect(row).toHaveCount(1);
  // This admin neither proposed it nor is its subject, so both controls are theirs. Approving
  // takes two presses, because the only way back is another proposal and another approval.
  await expect(row.getByTestId("proposal-blocked")).toHaveCount(0);
  await row.getByTestId("approve-role-button").click();
  await row.getByTestId("approve-role-confirm").click();

  // Waited on the screen rather than on the clock: the action revalidates the page, so a decided
  // proposal leaves the waiting list, and that is the moment the register has been written.
  await expect(page.getByTestId("approve-role-problem")).toHaveCount(0);
  await expect(page.getByTestId("role-change-row")).toHaveCount(0);

  // The roles the proposal named, installed — and the account otherwise untouched.
  const after = await registerRow(OPERATOR_SUB);
  expect((await memberRow(OPERATOR_SUB))?.roles).toEqual(["admin", "operator"]);
  expect(after?.roles).toEqual(["operator"]);
  expect(after?.provider).toBe("password");
  expect(after?.mfaRequired).toBe(true);
  expect(after?.hasSeed).toBe(true);
  expect(after?.active).toBe(true);

  expect(await proposals()).toEqual([
    {
      subjectSub: OPERATOR_SUB,
      proposerSub: ADMIN_SUB,
      state: "approved",
      approverSub: SECOND_ADMIN_SUB,
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
    },
  ]);

  // One chain for the whole deployment, and the change is in it — in order, and verified by the
  // real verifier rather than by a reading of the rows.
  const trail = await auditTrail();
  expect(trail.types).toContain("role_changed");
  expect(trail.valid).toBe(true);
  // Two sign-ins and one role change, in the order they happened.
  expect(trail.types.filter((type) => type === "role_changed")).toHaveLength(1);
  expect(trail.types.indexOf("role_changed")).toBeGreaterThan(
    trail.types.indexOf("operator_login"),
  );

  // And it stays empty across a reload: a decided proposal is not waiting for anybody.
  await page.reload();
  await expect(page.getByTestId("role-change-row")).toHaveCount(0);
  await expect(page.getByText("No role change is waiting")).toBeVisible();
});

test("the newly promoted admin can reach the team screen, and the register says why", async ({
  page,
}) => {
  // The point of the whole feature: a second admin now exists, created by two admins rather than
  // by one, so two operators approving a policy version are two people.
  await signInFully(page, OPERATOR_SUB, OPERATOR_PASSWORD, OPERATOR_SEED);
  const response = await page.goto("/team");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1, name: "Team" })).toBeVisible();
  await expect(page.getByTestId("promotion-panel")).toBeVisible();

  // And nobody decides a change to their own account. Proposing to take their own `admin` away is
  // allowed — standing down is a thing that happens — but the second pair of eyes is still
  // somebody else's.
  const panel = page.getByTestId("promotion-panel");
  await panel.getByLabel("Member").selectOption(OPERATOR_SUB);
  await panel.getByRole("radio", { name: /Revoke admin/ }).check();
  await panel.getByLabel("Role kept").selectOption("operator");
  await panel.getByTestId("propose-role-button").click();
  await expect(page.getByTestId("propose-role-created")).toBeVisible();

  const row = page.getByTestId("role-change-row");
  await expect(row).toHaveAttribute("data-grants-admin", "false");
  await expect(row.getByTestId("proposal-blocked")).toContainText("your own account");
  // Neither button: a demotion its own subject could withdraw would be a veto, and four eyes
  // would be defeated by the simpler of the two.
  await expect(row.getByTestId("approve-role-button")).toHaveCount(0);
  await expect(row.getByTestId("cancel-role-button")).toHaveCount(0);
  expect((await memberRow(OPERATOR_SUB))?.roles).toEqual(["admin", "operator"]);
});
