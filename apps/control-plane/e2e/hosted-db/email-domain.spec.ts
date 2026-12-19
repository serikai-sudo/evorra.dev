import { expect, test, type Page } from "@playwright/test";

import {
  ADMIN_PASSWORD,
  ADMIN_SEED,
  ADMIN_SUB,
  applicationSignals,
  applicationsOf,
  createRegister,
  dropRegister,
  provisionedRow,
  totpCodeFor,
  workspaceRow,
} from "./fixture";

/**
 * The contact-domain signal changing a decision, end to end: three applications from the same
 * licensed, unsanctioned bank (Bank CenterCredit, in the BVU register and on no sanctions list)
 * submitted through `/apply`, differing only in the contact address. Each is screened as it is
 * submitted, with nobody pressing anything: the corporate one is approved and provisioned by the
 * policy on its own; the throwaway one and the free-webmail one are left `collecting` for a person,
 * with the classification on record and no workspace, and a reviewer's re-run defers them again.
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

const BIN = "980640000093";

const APPLICANTS = [
  {
    address: "treasury@mailinator.com",
    slug: "bcc-throwaway",
    outcome: "disposable",
  },
  {
    address: "treasury@gmail.com",
    slug: "bcc-freemail",
    outcome: "free_webmail",
  },
  {
    address: "treasury@bcc-domain.example",
    slug: "bcc-corporate",
    outcome: "corporate",
  },
] as const;

const references = new Map<string, string>();

let clients = 0;

async function freshClient(page: Page): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.118.${String(clients)}` });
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

test("three applications from one licensed bank are received and screened as they arrive", async ({
  page,
}) => {
  for (const applicant of APPLICANTS) {
    await freshClient(page);
    await page.goto("/apply");
    await page.getByLabel("Contact email").fill(applicant.address);
    await page.getByLabel("Organization legal name").fill("Bank CenterCredit JSC");
    await page.getByLabel("Registration identifier").fill(BIN);
    await page.getByLabel("Requested workspace address").fill(applicant.slug);
    await page.getByTestId("apply-submit").click();

    await expect(page.getByTestId("apply-outcome")).toHaveAttribute("data-status", "submitted");
    const reference = (await page.getByTestId("apply-reference").textContent()) ?? "";
    expect(reference).toMatch(/^app_[A-Za-z0-9_-]{22}$/u);
    references.set(applicant.address, reference);
    expect(await applicationsOf(applicant.address)).toHaveLength(1);
    // Screened before the answer came back: all three readings are on record.
    expect(await applicationSignals(reference)).toEqual([
      { kind: "email_domain", outcome: applicant.outcome },
      { kind: "kz_bvu_registry", outcome: "match" },
      { kind: "ofac_sdn", outcome: "no_match" },
    ]);
  }
});

for (const applicant of APPLICANTS.filter((entry) => entry.outcome !== "corporate")) {
  test(`a ${applicant.outcome} contact is not approved automatically and stays collecting`, async ({
    page,
  }) => {
    const id = references.get(applicant.address) ?? "";
    // Left for a person by the screening at submission, before anybody signed in.
    expect(await provisionedRow(id)).toEqual({ state: "collecting", provisionedWorkspaceId: null });
    await signInAsAdmin(page);
    await page.goto(`/admissions?id=${id}`);
    await page.getByTestId("admission-detail").getByTestId("run-orchestrate").first().click();

    const result = page.getByTestId("run-result").first();
    await expect(result).toHaveAttribute("data-status", "deferred");
    await expect(result).toContainText("Still deferred");
    expect(await applicationSignals(id)).toEqual([
      { kind: "email_domain", outcome: applicant.outcome },
      { kind: "kz_bvu_registry", outcome: "match" },
      { kind: "ofac_sdn", outcome: "no_match" },
    ]);
    expect(await provisionedRow(id)).toEqual({ state: "collecting", provisionedWorkspaceId: null });
    expect(await workspaceRow(applicant.slug)).toBeUndefined();

    // The PDP denies on the classification alone, and the screen says why it is here.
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
    ).toContainText(applicant.outcome);
  });
}

test("the same bank from a corporate contact is approved and provisioned by the policy, unpressed", async ({
  page,
}) => {
  const corporate = APPLICANTS[2];
  const id = references.get(corporate.address) ?? "";
  // Provisioned at submission: nobody has signed in yet.
  expect(await provisionedRow(id)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: corporate.slug,
  });
  await signInAsAdmin(page);
  await page.goto(`/admissions?id=${id}`);
  await expect(page.getByTestId("admission-detail")).toHaveAttribute("data-state", "provisioned");
  await expect(page.getByTestId("run-orchestrate")).toHaveCount(0);

  expect(await applicationSignals(id)).toEqual([
    { kind: "email_domain", outcome: "corporate" },
    { kind: "kz_bvu_registry", outcome: "match" },
    { kind: "ofac_sdn", outcome: "no_match" },
  ]);
  expect(await provisionedRow(id)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: corporate.slug,
  });
  expect(await workspaceRow(corporate.slug)).toEqual({
    name: "Bank CenterCredit JSC",
    status: "active",
  });
});
