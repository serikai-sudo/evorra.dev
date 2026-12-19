import { PLATFORM_ADMISSION_PRINCIPAL } from "@mcpshield/audit";
import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  applicationCount,
  applicationsOf,
  asIntake,
  createRegister,
  dropRegister,
  platformActors,
  platformTrail,
  provisionedRow,
  totpCodeFor,
  workspaceRow,
} from "./fixture";

/**
 * The public door, against a real register and the real `evorra_intake` role of migration 0016:
 * a company applies at `/apply`, the pipeline decides the application before the answer comes
 * back and, when the policy approves, the workspace exists with nobody having pressed anything;
 * the address gets one live application and no second.
 *
 * Serial: one register for the file, and each case builds on the one before.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
});

test.afterAll(async () => {
  await dropRegister();
});

/** ForteBank is in the bank register (BVU) and on no sanctions list, so the policy clears it. */
const APPLICANT = "treasury@forte-apply.example";
const SLUG = "forte-apply";

let clients = 0;

/** One forwarded address per page, so the network counter sees each case as its own client. */
async function freshClient(page: Page): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.117.${String(clients)}` });
}

async function fillForte(page: Page, applicant = APPLICANT): Promise<void> {
  await page.goto("/apply");
  await page.getByLabel("Contact email").fill(applicant.toUpperCase());
  await page.getByLabel("Organization legal name").fill("ForteBank JSC");
  await page.getByLabel("Registration identifier").fill("990740000683");
  await page.getByLabel("Requested workspace address").fill(SLUG);
}

let applicationId = "";

test("a company applies and is approved and provisioned by the policy, with nobody pressing", async ({
  page,
}) => {
  await freshClient(page);
  await fillForte(page);
  await page.getByTestId("apply-submit").click();

  const outcome = page.getByTestId("apply-outcome");
  await expect(outcome).toHaveAttribute("data-status", "submitted");
  await expect(outcome).toContainText("Application received");
  applicationId = (await page.getByTestId("apply-reference").textContent()) ?? "";
  expect(applicationId).toMatch(/^app_[A-Za-z0-9_-]{22}$/u);

  const rows = await applicationsOf(APPLICANT);
  expect(rows).toHaveLength(1);
  const [row] = rows;
  expect(row).toMatchObject({
    id: applicationId,
    applicantSub: APPLICANT,
    orgLegalName: "ForteBank JSC",
    orgCountry: "KZ",
    orgIdentifierType: "kz_bin",
    orgIdentifierValue: "990740000683",
    requestedWorkspaceSlug: SLUG,
    state: "provisioned",
    decisionOutcome: "auto_approve",
  });
  expect(await provisionedRow(applicationId)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: SLUG,
  });
  expect(await workspaceRow(SLUG)).toEqual({ name: "ForteBank JSC", status: "active" });
  // Signed by the platform principal: no person approved it.
  expect(await platformActors()).toEqual([PLATFORM_ADMISSION_PRINCIPAL]);
  expect(await platformTrail()).toEqual({ types: ["tenant_provisioned"], valid: true });
  // Thirty days, the default lifetime, from the writer's own clock.
  expect((row?.expiresAt.getTime() ?? 0) - (row?.createdAt?.getTime() ?? 0)).toBe(2_592_000_000);
});

test("the same address applying again is told so, and no second application exists", async ({
  page,
}) => {
  await freshClient(page);
  await fillForte(page);
  await page.getByTestId("apply-submit").click();

  const outcome = page.getByTestId("apply-outcome");
  await expect(outcome).toHaveAttribute("data-status", "already_applied");
  await expect(outcome).toContainText(APPLICANT);
  expect(await applicationsOf(APPLICANT)).toHaveLength(1);
});

test("a malformed application is answered field by field and nothing is written", async ({
  page,
}) => {
  const before = await applicationCount();
  await freshClient(page);
  await fillForte(page, "other@forte-apply.example");
  await page.getByLabel("Registration identifier").fill("9712400013");
  await page.getByLabel("Requested workspace address").fill("Acme_Bank");
  await page.getByTestId("apply-submit").click();

  const outcome = page.getByTestId("apply-outcome");
  await expect(outcome).toHaveAttribute("data-status", "invalid_input");
  await expect(outcome).toContainText("Two fields need a fix");
  await expect(outcome).toContainText("9712400013 is 10.");
  await expect(outcome).toContainText("Acme_Bank is not allowed.");
  expect(await applicationCount()).toBe(before);
});

test("the console shows it already provisioned, with nothing left to press", async ({ page }) => {
  await freshClient(page);
  await page.goto("/signin");
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(ADMIN_SUB);
  await page.getByLabel(/^Password/u).fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(ADMIN_SEED, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/policies$/u);

  await page.goto(`/admissions?id=${applicationId}`);
  await expect(page.getByTestId("admission-detail")).toHaveAttribute("data-state", "provisioned");
  await expect(page.getByTestId("run-orchestrate")).toHaveCount(0);
  // Seeing it changed nothing: still one provisioning on the platform chain.
  expect(await platformTrail()).toEqual({ types: ["tenant_provisioned"], valid: true });
});
test("evorra_intake can insert a collecting application and nothing else", async () => {
  const columns =
    "id, applicant_sub, org_legal_name, org_country, org_identifier_type, org_identifier_value, requested_workspace_slug, state, created_at, expires_at";
  const values = (id: string, sub: string, state: string) =>
    `'${id}', '${sub}', 'Probe LLP', 'KZ', 'kz_bin', '123456789012', 'probe', '${state}', date_trunc('milliseconds', now()), date_trunc('milliseconds', now()) + interval '1 day'`;

  // (1) The ten granted columns, collecting: accepted.
  expect(
    await asIntake(
      `INSERT INTO tenant_applications (${columns}) VALUES (${values("app_probeAAAAAAAAAAAAAAAAA", "probe@intake.example", "collecting")})`,
    ),
  ).toBe("ok");
  // (2) A decided row needs the decision columns, which the role has no grant on.
  expect(
    await asIntake(
      `INSERT INTO tenant_applications (${columns}, decision_outcome, decided_at) VALUES (${values("app_probeBBBBBBBBBBBBBBBBB", "probe2@intake.example", "decided")}, 'auto_approve', date_trunc('milliseconds', now()))`,
    ),
  ).toBe("42501");
  // (2b) The shape drizzle's insert builder sends: a decision column named with DEFAULT.
  expect(
    await asIntake(
      `INSERT INTO tenant_applications (${columns}, decision_outcome) VALUES (${values("app_probeCCCCCCCCCCCCCCCCC", "probe3@intake.example", "collecting")}, DEFAULT)`,
    ),
  ).toBe("42501");
  // (3) No read, not even of the row it just wrote.
  expect(await asIntake("SELECT * FROM tenant_applications")).toBe("42501");
  // (4) No rewrite.
  expect(await asIntake("UPDATE tenant_applications SET org_legal_name = 'Changed'")).toBe("42501");
  // (5) One live application per address: the partial unique index answers.
  expect(
    await asIntake(
      `INSERT INTO tenant_applications (${columns}) VALUES (${values("app_probeDDDDDDDDDDDDDDDDD", "probe@intake.example", "collecting")})`,
    ),
  ).toBe("23505");
});
