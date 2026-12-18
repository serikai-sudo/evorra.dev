import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  applicationCount,
  asStatus,
  createRegister,
  dropRegister,
  provisionedRow,
  totpCodeFor,
} from "./fixture";

/**
 * The status link, end to end against a real register and the real `evorra_status` role of
 * migration 0018: a company applies at `/apply`, gets a signed link once, and that link shows the
 * application under review, then approved and live once the policy has decided and provisioned it.
 * A sanctioned name is shown as not approved. An edited link opens nothing. And the role behind
 * the page reads the eight columns it shows and nothing else.
 *
 * Serial: one register for the file, and each case reads what the one before submitted.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
});

test.afterAll(async () => {
  await dropRegister();
});

/** Kaspi is in the bank register (BVU) and on no sanctions list, so the policy clears it. */
const KASPI = {
  address: "treasury@kaspi-status.example",
  name: "Kaspi Bank JSC",
  bin: "971240001315",
  slug: "kaspi-status",
};

/** A name the sanctions snapshot holds: the policy declines it automatically. */
const SANCTIONED = {
  address: "treasury@vtb-status.example",
  name: "BANK VTB KAZAKHSTAN JOINT STOCK COMPANY",
  bin: "940140000385",
  slug: "vtb-status",
};

const links = new Map<string, { readonly link: string; readonly reference: string }>();

let clients = 0;

async function freshClient(page: Page): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.119.${String(clients)}` });
}

async function signInAsAdmin(page: Page): Promise<void> {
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
}

async function apply(page: Page, applicant: typeof KASPI): Promise<void> {
  await freshClient(page);
  await page.goto("/apply");
  await page.getByLabel("Contact email").fill(applicant.address);
  await page.getByLabel("Organization legal name").fill(applicant.name);
  await page.getByLabel("Registration identifier").fill(applicant.bin);
  await page.getByLabel("Requested workspace address").fill(applicant.slug);
  await page.getByTestId("apply-submit").click();

  await expect(page.getByTestId("apply-outcome")).toHaveAttribute("data-status", "submitted");
  const reference = (await page.getByTestId("apply-reference").textContent()) ?? "";
  expect(reference).toMatch(/^app_[A-Za-z0-9_-]{22}$/u);
  const handoff = page.getByTestId("apply-status-handoff");
  await expect(handoff).toContainText("Save your status link");
  await expect(handoff.getByRole("button", { name: "Copy" })).toBeVisible();
  const link = (await page.getByTestId("apply-status-link").textContent()) ?? "";
  expect(link).toMatch(/\/apply\/status\/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
  links.set(applicant.address, { link, reference });
}

async function runPipeline(page: Page, reference: string): Promise<void> {
  await signInAsAdmin(page);
  await page.goto(`/admissions?id=${reference}`);
  await page.getByTestId("admission-detail").getByTestId("run-orchestrate").first().click();
}

function pathOf(link: string): string {
  return link.slice(link.indexOf("/apply/status/"));
}

test("a submitted application hands over a signed link that shows it under review", async ({
  page,
}) => {
  await apply(page, KASPI);
  const { link, reference } = links.get(KASPI.address) ?? { link: "", reference: "" };

  const response = await page.goto(pathOf(link));
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Under review");
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "under_review");
  await expect(page.getByTestId("status-reference")).toHaveText(reference);
  await expect(page.getByTestId("status-organization")).toHaveText(KASPI.name);
  await expect(page.locator("body")).not.toContainText(KASPI.address);
  await expect(page.locator("body")).not.toContainText(KASPI.bin);
});

test("after the policy approves and provisions it, the same link shows the workspace live", async ({
  page,
}) => {
  const { link, reference } = links.get(KASPI.address) ?? { link: "", reference: "" };
  await runPipeline(page, reference);
  await expect(page.getByTestId("admission-detail")).toHaveAttribute("data-state", "provisioned");
  expect(await provisionedRow(reference)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: KASPI.slug,
  });

  const visitor = await page
    .context()
    .browser()
    ?.newPage({
      baseURL: new URL(page.url()).origin,
    });
  if (visitor === undefined) throw new Error("no browser");
  try {
    await visitor.goto(pathOf(link));
    await expect(visitor.getByRole("heading", { level: 1 })).toHaveText("Your workspace is ready");
    await expect(visitor.getByTestId("status-view")).toHaveAttribute("data-kind", "approved_ready");
    await expect(visitor.getByTestId("status-workspace")).toHaveText(`evorra.dev/${KASPI.slug}`);
    await expect(visitor.getByTestId("status-reference")).toHaveText(reference);
    await expect(visitor.getByTestId("status-view")).toContainText("The policy approved");
    await expect(visitor.getByTestId("status-steps").getByRole("listitem")).toHaveCount(4);
  } finally {
    await visitor.close();
  }
});

test("a sanctioned name is shown as not approved, by the policy", async ({ page }) => {
  await apply(page, SANCTIONED);
  const { link, reference } = links.get(SANCTIONED.address) ?? { link: "", reference: "" };
  await runPipeline(page, reference);
  await expect(page.getByTestId("admission-detail")).toHaveAttribute("data-state", "decided");

  await page.goto(pathOf(link));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Not approved");
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "not_approved");
  await expect(page.getByTestId("status-view")).toContainText("A sanctions screening stopped");
  await expect(page.getByTestId("status-workspace")).toHaveCount(0);
});

test("an edited link opens nothing, and says no more than a made-up one", async ({ page }) => {
  const { link, reference } = links.get(KASPI.address) ?? { link: "", reference: "" };
  const path = pathOf(link);
  const last = path.at(-1) === "A" ? "B" : "A";
  for (const forged of [`${path.slice(0, -1)}${last}`, "/apply/status/garbage"]) {
    const response = await page.goto(forged);
    expect(response?.status()).toBe(200);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "This link does not open an application",
    );
    await expect(page.locator("body")).not.toContainText(reference);
    await expect(page.locator("body")).not.toContainText(KASPI.slug);
  }
});

test("evorra_status reads the eight columns it shows and nothing else", async () => {
  const eight =
    "SELECT id, state, decision_outcome, provisioned_workspace_id, requested_workspace_slug, org_legal_name, created_at, decided_at FROM tenant_applications LIMIT 1";
  expect(await asStatus(eight)).toBe("ok");
  for (const refused of [
    "SELECT applicant_sub FROM tenant_applications LIMIT 1",
    "SELECT org_identifier_value FROM tenant_applications LIMIT 1",
    "SELECT expires_at FROM tenant_applications LIMIT 1",
    "SELECT * FROM tenant_applications LIMIT 1",
    "UPDATE tenant_applications SET state = 'archived'",
    "INSERT INTO tenant_applications (id) VALUES ('app_0000000000000000000000')",
    "SELECT id FROM tenant_application_signals LIMIT 1",
    "SELECT id FROM workspaces LIMIT 1",
  ]) {
    expect(await asStatus(refused), refused).toBe("42501");
  }

  // DELETE is not refused but swallowed: `tenant_applications_no_delete` (0012) rewrites it to
  // nothing before any privilege is checked. What matters is that no row goes.
  const before = await applicationCount();
  expect(before).toBeGreaterThan(0);
  await asStatus("DELETE FROM tenant_applications");
  expect(await applicationCount()).toBe(before);
});
