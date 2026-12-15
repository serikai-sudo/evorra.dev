import { expect, test, type Page } from "@playwright/test";

import { provisionWorkspace } from "../../src/lib/admission-provisioning";
import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  PROVISIONABLE_APPLICATION,
  PROVISIONED_SLUG,
  SAME_SLUG_APPLICATION,
  admissionHandle,
  auditTrail,
  createRegister,
  dropRegister,
  platformTrail,
  provisionedRow,
  seedDecidedApplications,
  totpCodeFor,
  workspaceRow,
} from "./fixture";

/**
 * Provisioning a workspace from an application decided by hand, against a real register, the real
 * `evorra_admission` role of migrations 0014 and 0015, and the real chain.
 *
 * There is no button for it yet, so the writer is called directly, with the handle the console
 * would give it. The admin signs in through the console first, so the deployment's trail holds
 * their login the way it would in practice: in the bank's own chain, while the provisioning goes
 * to the platform chain that belongs to no tenant.
 *
 * Serial: one register for the file, and each case builds on the one before.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
  await seedDecidedApplications();
});

test.afterAll(async () => {
  await dropRegister();
});

async function signInFully(page: Page): Promise<void> {
  await page.setExtraHTTPHeaders({ "x-forwarded-for": "203.0.116.1" });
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
