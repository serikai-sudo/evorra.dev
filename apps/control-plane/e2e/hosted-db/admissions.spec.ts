import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  APPROVABLE_APPLICATION,
  DEFERRED_APPLICATION,
  OPERATOR_PASSWORD,
  OPERATOR_SEED,
  OPERATOR_SUB,
  applicationRow,
  applicationSignals,
  auditTrail,
  createRegister,
  dropRegister,
  seedApplications,
  totpCodeFor,
} from "./fixture";

/**
 * The admissions screen against a real register, real collectors and the real Cedar engine.
 *
 * The admin is on the reviewer list this config sets (`EVORRA_ORGANIZATION_REVIEWERS`); the
 * operator is not. One application has a BIN the bank register does not know, so the pipeline can
 * only hand it to a person, and the admin approves it by hand; the other is Kaspi's, so the policy
 * approves it on its own and the pipeline provisions it. Neither decision writes to the bank's audit
 * chain — no admission event type exists yet, and the provisioning goes to the platform chain —
 * and the bank's chain must come out of the run exactly as valid as it went in.
 *
 * Serial: one register for the file, and each case builds on the decisions of the one before.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
  await seedApplications();
});

test.afterAll(async () => {
  await dropRegister();
});

let clients = 0;

async function signInFully(
  page: Page,
  email: string,
  password: string,
  secret: string,
): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.115.${String(clients)}` });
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

test("a reviewer on the list sees the queue, re-runs a deferred application and approves it by hand", async ({
  page,
}) => {
  const before = await auditTrail();
  expect(before.valid).toBe(true);

  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  const nav = page.getByRole("navigation", { name: "Main" });
  await nav.getByRole("link", { name: "Admissions", exact: true }).click();
  await expect(page).toHaveURL(/\/admissions$/u);
  await expect(page.getByRole("heading", { level: 1, name: "Admissions" })).toBeVisible();
  await expect(page.getByTestId("admission-row")).toHaveCount(2);

  await page
    .getByTestId("admission-row")
    .filter({ hasText: "Unknown Trading LLP" })
    .getByRole("link")
    .click();
  const detail = page.getByTestId("admission-detail");
  await expect(detail).toHaveAttribute("data-application-id", DEFERRED_APPLICATION);
  // The PDP tab first, and with no readings yet there is nothing to ask the engine.
  await expect(page.getByTestId("admission-panel-pdp")).toBeVisible();
  await expect(page.getByTestId("pdp-no-decision")).toBeVisible();
  await expect(page.getByTestId("pdp-policy-source")).toContainText("approveAdmission");

  await detail.getByTestId("run-orchestrate").first().click();
  await expect(page.getByTestId("run-result").first()).toHaveAttribute("data-status", "deferred");
  await expect(page.getByTestId("run-result").first()).toContainText("Still deferred");
  expect(await applicationSignals(DEFERRED_APPLICATION)).toEqual([
    { kind: "email_domain", outcome: "corporate" },
    { kind: "kz_bvu_registry", outcome: "no_match" },
    { kind: "ofac_sdn", outcome: "no_match" },
  ]);
  expect((await applicationRow(DEFERRED_APPLICATION))?.state).toBe("collecting");

  // Read again: the engine's answer for the readings now on record, and the reason it is here.
  await page.reload();
  await expect(page.getByTestId("pdp-decision")).toHaveAttribute("data-decision", "deny");
  await expect(page.getByTestId("pdp-routing")).toHaveAttribute(
    "data-routing",
    "incomplete_signals",
  );
  await page.getByTestId("admission-tab-signals").click();
  await expect(page.getByTestId("signal-row")).toHaveCount(3);
  await expect(
    page.getByTestId("signal-row").filter({ hasText: "Contact email domain" }),
  ).toContainText("corporate");
  await expect(page.getByTestId("ofac-snapshot-note")).toBeVisible();

  // The queue tells deferred from collecting by the readings on record: the one that ran is
  // deferred, the one that did not is still collecting.
  await page.goto("/admissions?filter=deferred");
  await expect(page.getByTestId("admission-row")).toHaveCount(1);
  await expect(page.getByTestId("admission-row")).toContainText("Unknown Trading LLP");
  await expect(page.getByTestId("admission-row")).toContainText("Deferred");
  await page.goto("/admissions?filter=collecting");
  await expect(page.getByTestId("admission-row")).toHaveCount(1);
  await expect(page.getByTestId("admission-row")).toContainText("Kaspi Bank");
  await page.goto(`/admissions?id=${DEFERRED_APPLICATION}`);

  await page.getByTestId("admission-tab-actions").click();
  await page
    .getByTestId("manual-approve-note")
    .fill("Registered with the state register; called the CFO.");
  await page.getByTestId("manual-approve").click();
  // One press arms, and nothing is written yet.
  expect((await applicationRow(DEFERRED_APPLICATION))?.state).toBe("collecting");
  await page.getByTestId("manual-approve-confirm").click();
  // The page reads the register again and the application is no longer open.
  await expect(page.getByTestId("admission-detail")).toHaveAttribute("data-state", "decided");
  await expect(page.getByTestId("action-decided")).toContainText("Approved by hand");

  const row = await applicationRow(DEFERRED_APPLICATION);
  expect(row?.state).toBe("decided");
  expect(row?.decisionOutcome).toBe("manual_approve");
  expect(row?.decidedAt).toBeInstanceOf(Date);

  // Nothing was appended to the chain, and what was there still verifies.
  const after = await auditTrail();
  expect(after.valid).toBe(true);
  // The only entries added are this test's own sign in.
  expect(after.types.slice(0, before.types.length)).toEqual(before.types);
  expect(new Set(after.types.slice(before.types.length))).toEqual(new Set(["operator_login"]));
  expect(after.types.filter((type) => type.startsWith("admission"))).toEqual([]);
});

test("the pipeline approves an application the policy allows, on its own, and provisions it", async ({
  page,
}) => {
  await signInFully(page, ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED);
  await page.goto(`/admissions?id=${APPROVABLE_APPLICATION}`);
  await page.getByTestId("admission-detail").getByTestId("run-orchestrate").first().click();
  // Approved and provisioned in one press, so the page reads the register again and the button is
  // gone with its result. The provisioning itself is proved in `provisioning.spec.ts`.
  const detail = page.getByTestId("admission-detail");
  await expect(detail).toHaveAttribute("data-state", "provisioned");
  await expect(detail).toContainText("Provisioned");
  const row = await applicationRow(APPROVABLE_APPLICATION);
  expect(row?.state).toBe("provisioned");
  expect(row?.decisionOutcome).toBe("auto_approve");

  // A provisioned application offers nothing more to press.
  await page.goto(`/admissions?id=${APPROVABLE_APPLICATION}&tab=actions`);
  await expect(page.getByTestId("run-orchestrate")).toHaveCount(0);
  await expect(page.getByTestId("manual-approve")).toHaveCount(0);

  await page.goto("/admissions?filter=approved");
  await expect(page.getByTestId("admission-row")).toHaveCount(2);
});

test("an operator who is not on the list is refused and not offered the screen", async ({
  page,
}) => {
  await signInFully(page, OPERATOR_SUB, OPERATOR_PASSWORD, OPERATOR_SEED);
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Governance", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Admissions", exact: true })).toHaveCount(0);
  const response = await page.goto("/admissions");
  expect(response?.status()).toBe(403);
  await expect(
    page.getByRole("heading", { level: 1, name: "Admissions reviewers only" }),
  ).toBeVisible();
  await expect(page.getByTestId("admissions-queue")).toHaveCount(0);
});
