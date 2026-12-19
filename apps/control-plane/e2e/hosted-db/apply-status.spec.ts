import { expect, test, type Page } from "@playwright/test";

import {
  applicationCount,
  applicationRow,
  asStatus,
  createRegister,
  dropRegister,
  provisionedRow,
} from "./fixture";

/**
 * The status link, end to end against a real register and the real `evorra_status` role of
 * migration 0018: a company applies at `/apply`, the pipeline decides it before the answer comes
 * back, and the signed link handed over once shows that decision with nobody having pressed
 * anything: a licensed bank on a corporate address is approved and live, the same bank on a free
 * mailbox waits under review for a person, and a sanctioned name is not approved. An edited link
 * opens nothing. And the role behind the page reads the eight columns it shows and nothing else.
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

/** The same licensed bank from a free mailbox: the policy leaves it to a reviewer. */
const KASPI_FREE_MAIL = {
  address: "kaspi.treasury@gmail.com",
  name: "Kaspi Bank JSC",
  bin: "971240001315",
  slug: "kaspi-review",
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

function pathOf(link: string): string {
  return link.slice(link.indexOf("/apply/status/"));
}

test("a policy-approved application's link shows the workspace live, with nobody pressing", async ({
  page,
}) => {
  await apply(page, KASPI);
  const { link, reference } = links.get(KASPI.address) ?? { link: "", reference: "" };
  expect(await provisionedRow(reference)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: KASPI.slug,
  });

  const response = await page.goto(pathOf(link));
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Your workspace is ready");
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "approved_ready");
  await expect(page.getByTestId("status-workspace")).toHaveText(`evorra.dev/${KASPI.slug}`);
  await expect(page.getByTestId("status-reference")).toHaveText(reference);
  await expect(page.getByTestId("status-organization")).toHaveText(KASPI.name);
  await expect(page.getByTestId("status-view")).toContainText("The policy approved");
  await expect(page.getByTestId("status-steps").getByRole("listitem")).toHaveCount(4);
  await expect(page.locator("body")).not.toContainText(KASPI.address);
  await expect(page.locator("body")).not.toContainText(KASPI.bin);
});

test("the same bank from a free mailbox is left for a reviewer, and its link says under review", async ({
  page,
}) => {
  await apply(page, KASPI_FREE_MAIL);
  const { link, reference } = links.get(KASPI_FREE_MAIL.address) ?? { link: "", reference: "" };
  expect(await provisionedRow(reference)).toEqual({
    state: "collecting",
    provisionedWorkspaceId: null,
  });

  await page.goto(pathOf(link));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Under review");
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "under_review");
  await expect(page.getByTestId("status-reference")).toHaveText(reference);
  await expect(page.locator("body")).not.toContainText(KASPI_FREE_MAIL.address);
});

test("a sanctioned name is shown as not approved, by the policy, with nobody pressing", async ({
  page,
}) => {
  await apply(page, SANCTIONED);
  const { link, reference } = links.get(SANCTIONED.address) ?? { link: "", reference: "" };
  expect((await applicationRow(reference))?.state).toBe("decided");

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
