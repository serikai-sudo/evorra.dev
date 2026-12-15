import { PLATFORM_ADMISSION_PRINCIPAL } from "@mcpshield/audit";
import { expect, test, type Page } from "@playwright/test";

import { autoProvisionWorkspace, provisionWorkspace } from "../../src/lib/admission-provisioning";
import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  APPROVABLE_APPLICATION,
  PROVISIONABLE_APPLICATION,
  PROVISIONED_SLUG,
  SAME_SLUG_APPLICATION,
  STRAGGLER_APPLICATION,
  STRAGGLER_SLUG,
  STRAGGLER_TAKEN_APPLICATION,
  admissionHandle,
  auditTrail,
  createRegister,
  dropRegister,
  platformActors,
  platformTrail,
  provisionedRow,
  seedApplications,
  seedAutoDecidedApplications,
  seedDecidedApplications,
  totpCodeFor,
  workspaceRow,
} from "./fixture";

/**
 * Provisioning a workspace from an approved application, against a real register, the real
 * `evorra_admission` role of migrations 0014 and 0015, and the real chain.
 *
 * Two doors. A hand-approved application has no button yet, so its writer is called directly,
 * with the handle the console would give it. A policy-approved one is provisioned by the pipeline
 * button itself, and its entry is signed by the platform principal rather than the admin. The admin signs in through the console first, so the deployment's trail holds
 * their login the way it would in practice: in the bank's own chain, while the provisioning goes
 * to the platform chain that belongs to no tenant.
 *
 * Serial: one register for the file, and each case builds on the one before.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
  await seedDecidedApplications();
  await seedApplications();
  await seedAutoDecidedApplications();
});

test.afterAll(async () => {
  await dropRegister();
});

let clients = 0;

async function signInFully(page: Page): Promise<void> {
  // One address per sign in, so the login limiter counts each as its own client.
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.116.${String(clients)}` });
  await page.goto("/signin");
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(ADMIN_SUB);
  await page.getByLabel(/^Password/u).fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(ADMIN_SEED, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/policies$/u);
}

async function autoProvision(applicationId: string) {
  const handle = admissionHandle();
  try {
    return await autoProvisionWorkspace(
      { db: handle.db, clock: () => Date.now() },
      { applicationId },
    );
  } finally {
    await handle.close();
  }
}

async function provision(applicationId: string) {
  const handle = admissionHandle();
  try {
    return await provisionWorkspace(
      { db: handle.db, clock: () => Date.now(), allowlist: ADMIN_SUB },
      { applicationId, actorSub: ADMIN_SUB, actorRoles: ["admin"] },
    );
  } finally {
    await handle.close();
  }
}

test("an admin on the list provisions the workspace, and the platform chain records it", async ({
  page,
}) => {
  await signInFully(page);
  const bankBefore = await auditTrail();
  expect(bankBefore.types.at(-1)).toBe("operator_login");
  expect(await platformTrail()).toEqual({ types: [], valid: true });

  await expect(provision(PROVISIONABLE_APPLICATION)).resolves.toEqual({
    ok: true,
    workspaceId: PROVISIONED_SLUG,
    already: false,
  });

  expect(await workspaceRow(PROVISIONED_SLUG)).toEqual({
    name: "Steppe Logistics LLP",
    status: "active",
  });
  expect(await provisionedRow(PROVISIONABLE_APPLICATION)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: PROVISIONED_SLUG,
  });
  expect(await platformTrail()).toEqual({ types: ["tenant_provisioned"], valid: true });
  // The admin's login stays the last word of the bank's chain: nothing was written into a tenant.
  expect(await auditTrail()).toEqual(bankBefore);
});

test("a second press answers already and appends nothing", async () => {
  await expect(provision(PROVISIONABLE_APPLICATION)).resolves.toEqual({
    ok: true,
    workspaceId: PROVISIONED_SLUG,
    already: true,
  });
  expect(await platformTrail()).toEqual({ types: ["tenant_provisioned"], valid: true });
});

test("a second application for the same slug is refused and stays decided", async () => {
  await expect(provision(SAME_SLUG_APPLICATION)).resolves.toEqual({
    ok: false,
    code: "slug_taken",
  });
  expect(await provisionedRow(SAME_SLUG_APPLICATION)).toEqual({
    state: "decided",
    provisionedWorkspaceId: null,
  });
  expect(await workspaceRow(PROVISIONED_SLUG)).toEqual({
    name: "Steppe Logistics LLP",
    status: "active",
  });
  expect(await platformTrail()).toEqual({ types: ["tenant_provisioned"], valid: true });
});

test("the pipeline approves Kaspi on its own and provisions it, signed by the platform principal", async ({
  page,
}) => {
  await signInFully(page);
  const bankBefore = await auditTrail();
  await page.goto(`/admissions?id=${APPROVABLE_APPLICATION}`);
  await page.getByTestId("admission-detail").getByTestId("run-orchestrate").first().click();

  // One press: decided by the policy, then provisioned, then the page reads the register again.
  const detail = page.getByTestId("admission-detail");
  await expect(detail).toHaveAttribute("data-state", "provisioned");
  await expect(detail).toContainText("Provisioned");
  await expect(page.getByTestId("run-orchestrate")).toHaveCount(0);

  expect(await provisionedRow(APPROVABLE_APPLICATION)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: "kaspi-e2e",
  });
  expect(await workspaceRow("kaspi-e2e")).toEqual({ name: "Kaspi Bank", status: "active" });
  expect(await platformTrail()).toEqual({
    types: ["tenant_provisioned", "tenant_provisioned"],
    valid: true,
  });
  // The hand-approved one was signed by the admin, this one by the pipeline that approved it.
  expect(await platformActors()).toEqual([ADMIN_SUB, PLATFORM_ADMISSION_PRINCIPAL]);
  // Nothing went into the bank's chain beyond this test's own sign in.
  const bankAfter = await auditTrail();
  expect(bankAfter.valid).toBe(true);
  expect(bankAfter.types.slice(0, bankBefore.types.length)).toEqual(bankBefore.types);
  expect(bankAfter.types).not.toContain("tenant_provisioned");
});

test("the pipeline's door answers already on a second call and appends nothing", async () => {
  await expect(autoProvision(APPROVABLE_APPLICATION)).resolves.toEqual({
    ok: true,
    workspaceId: "kaspi-e2e",
    already: true,
  });
  expect((await platformTrail()).types).toHaveLength(2);
});

test("neither door provisions the other's decision", async () => {
  // A person approved this one; the pipeline does not take it.
  await expect(autoProvision(SAME_SLUG_APPLICATION)).resolves.toEqual({
    ok: false,
    code: "not_auto_approval",
  });
  expect(await provisionedRow(SAME_SLUG_APPLICATION)).toEqual({
    state: "decided",
    provisionedWorkspaceId: null,
  });
  // The policy approved this one; the human door does not take it.
  await expect(provision(STRAGGLER_APPLICATION)).resolves.toEqual({
    ok: false,
    code: "not_manual_approval",
  });
  expect(await provisionedRow(STRAGGLER_APPLICATION)).toEqual({
    state: "decided",
    provisionedWorkspaceId: null,
  });
  expect((await platformTrail()).types).toHaveLength(2);
});

test("a re-run finishes a policy approval whose workspace never came", async ({ page }) => {
  await signInFully(page);
  await page.goto(`/admissions?id=${STRAGGLER_APPLICATION}`);
  const detail = page.getByTestId("admission-detail");
  await expect(detail).toHaveAttribute("data-state", "decided");
  await detail.getByTestId("run-orchestrate").first().click();

  await expect(detail).toHaveAttribute("data-state", "provisioned");
  expect(await provisionedRow(STRAGGLER_APPLICATION)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: STRAGGLER_SLUG,
  });
  expect(await workspaceRow(STRAGGLER_SLUG)).toEqual({
    name: "Halyk Straggler JSC",
    status: "active",
  });
  expect(await platformTrail()).toEqual({
    types: ["tenant_provisioned", "tenant_provisioned", "tenant_provisioned"],
    valid: true,
  });
  expect((await platformActors()).at(-1)).toBe(PLATFORM_ADMISSION_PRINCIPAL);
});

test("a workspace that cannot be created is said, and the decision stands", async ({ page }) => {
  await signInFully(page);
  await page.goto(`/admissions?id=${STRAGGLER_TAKEN_APPLICATION}`);
  const detail = page.getByTestId("admission-detail");
  await detail.getByTestId("run-orchestrate").first().click();

  const result = detail.getByTestId("run-result").first();
  await expect(result).toHaveAttribute("data-status", "unprovisioned");
  await expect(result).toHaveAttribute("role", "alert");
  await expect(result).toContainText("workspace was not created");
  await expect(result).toContainText("already holds the slug");
  // Still decided, still offered: pressing again after the slug is freed would finish it.
  await expect(detail).toHaveAttribute("data-state", "decided");
  await expect(detail.getByTestId("run-orchestrate").first()).toBeVisible();

  expect(await provisionedRow(STRAGGLER_TAKEN_APPLICATION)).toEqual({
    state: "decided",
    provisionedWorkspaceId: null,
  });
  expect(await workspaceRow(PROVISIONED_SLUG)).toEqual({
    name: "Steppe Logistics LLP",
    status: "active",
  });
  expect((await platformTrail()).types).toHaveLength(3);
});
