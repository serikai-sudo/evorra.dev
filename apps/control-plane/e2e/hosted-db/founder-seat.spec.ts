import { expect, test, type Page } from "@playwright/test";

import {
  asFounder,
  asStatus,
  auditTrail,
  createRegister,
  dropRegister,
  founderRowCount,
  provisionedRow,
  registerRow,
  totpCodeFor,
  workspaceCounts,
  workspaceMember,
} from "./fixture";

/**
 * The first operator of an approved workspace, seated from the status link, end to end against a
 * real register and the real `0020` functions: a bank applies at `/apply`, the policy approves and
 * provisions it before the answer comes back, the status link shows the set-up form, the applicant
 * chooses a password and enrols an authenticator, and signs in as the workspace's administrator.
 * The seat works once: the link then says the operator is set up, a second form already on screen
 * is refused, and the role behind it reads no table at all.
 *
 * Serial: one register for the file, and each case reads what the one before did.
 */

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await createRegister();
});

test.afterAll(async () => {
  await dropRegister();
});

const KASPI = {
  address: "treasury@kaspi-founder.example",
  name: "Kaspi Bank JSC",
  bin: "971240001315",
  slug: "kaspi-founder",
};

/** The same bank from a free mailbox: left for a reviewer, so no workspace and no seat. */
const KASPI_FREE_MAIL = {
  address: "kaspi.founder@gmail.com",
  name: "Kaspi Bank JSC",
  bin: "971240001315",
  slug: "kaspi-founder-review",
};

const PASSWORD = "the founder chose this one";

let clients = 0;
let link = "";
let reference = "";
let seed = "";

async function freshClient(page: Page): Promise<void> {
  clients += 1;
  await page.setExtraHTTPHeaders({ "x-forwarded-for": `203.0.121.${String(clients)}` });
}

async function apply(page: Page, applicant: typeof KASPI): Promise<{ link: string; ref: string }> {
  await freshClient(page);
  await page.goto("/apply");
  await page.getByLabel("Contact email").fill(applicant.address);
  await page.getByLabel("Organization legal name").fill(applicant.name);
  await page.getByLabel("Registration identifier").fill(applicant.bin);
  await page.getByLabel("Requested workspace address").fill(applicant.slug);
  await page.getByTestId("apply-submit").click();
  await expect(page.getByTestId("apply-outcome")).toHaveAttribute("data-status", "submitted");
  const ref = (await page.getByTestId("apply-reference").textContent()) ?? "";
  const full = (await page.getByTestId("apply-status-link").textContent()) ?? "";
  return { link: full.slice(full.indexOf("/apply/status/")), ref };
}

async function fillSeat(page: Page, secret: string): Promise<void> {
  await page.getByLabel(/^Password/u).fill(PASSWORD);
  await page.getByLabel("Repeat password").fill(PASSWORD);
  await page.getByLabel("Six digit code").fill(totpCodeFor(secret, Date.now()));
  await page.getByTestId("claim-button").click();
}

test("the status link of an approved bank offers the seat, and the applicant takes it", async ({
  page,
  browser,
}) => {
  ({ link, ref: reference } = await apply(page, KASPI));
  expect(await provisionedRow(reference)).toEqual({
    state: "provisioned",
    provisionedWorkspaceId: KASPI.slug,
  });
  expect(await workspaceCounts(KASPI.slug)).toEqual({ operators: 0, members: 0, policies: 0 });

  // A second visitor holding the same link opens the form first and keeps it on screen.
  const second = await browser.newPage();
  await freshClient(second);
  await second.goto(link);
  await expect(second.getByTestId("founder-seat")).toHaveAttribute("data-kind", "open");
  const secondSeed = (await second.getByTestId("claim-seed").innerText()).replace(/\s+/gu, "");

  await freshClient(page);
  const response = await page.goto(link);
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "approved_ready");
  const seat = page.getByTestId("founder-seat");
  await expect(seat).toHaveAttribute("data-kind", "open");
  await expect(seat.getByRole("heading", { level: 2 })).toHaveText("Set up the first operator");
  await expect(page.getByTestId("totp-qr")).toBeVisible();
  await expect(
    page.getByText(`otpauth://totp/evorra:${KASPI.slug}`, { exact: false }),
  ).toBeVisible();
  // The page still never says whose application it is.
  await expect(page.locator("body")).not.toContainText(KASPI.address);
  await expect(page.locator("body")).not.toContainText("separate one-time invitation");

  seed = (await page.getByTestId("claim-seed").innerText()).replace(/\s+/gu, "");
  expect(seed).toMatch(/^[A-Z2-7]{32}$/u);
  expect(seed).not.toBe(secondSeed);
  await fillSeat(page, seed);
  await expect(page).toHaveURL(/\/signin\?claimed=1$/u);
  await expect(page.getByTestId("claimed-notice")).toBeVisible();

  // The form the second visitor kept is refused: the seat is taken, and nothing more is created.
  await fillSeat(second, secondSeed);
  await expect(second.getByTestId("claim-problem")).toContainText("already set up");
  await second.close();

  expect(await registerRow(KASPI.address)).toMatchObject({
    provider: "password",
    mfaRequired: true,
    hasSeed: true,
    roles: ["reviewer"],
    active: true,
  });
  expect(await workspaceMember(KASPI.slug, KASPI.address)).toEqual({
    roles: ["admin"],
    active: true,
  });
  expect(await workspaceCounts(KASPI.slug)).toEqual({ operators: 1, members: 1, policies: 1 });
});

test("the seat is in the workspace's own chain, and the chain verifies", async () => {
  const trail = await auditTrail(KASPI.slug);
  expect(trail.types[0]).toBe("operator_activated");
  expect(trail.types.filter((type) => type === "operator_activated")).toHaveLength(1);
  expect(trail.valid).toBe(true);
});

test("the founder signs in with the two secrets only they know, as the workspace's admin", async ({
  page,
}) => {
  await freshClient(page);
  await page.goto("/signin");
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await page.getByLabel("Work email").fill(KASPI.address);
  await page.getByLabel(/^Password/u).fill(PASSWORD);
  await page.getByRole("button", { name: "Continue to two-factor" }).click();
  await expect(page).toHaveURL(/\/signin\/totp$/u);
  await page.getByLabel("Six digit code").fill(totpCodeFor(seed, Date.now()));
  await page.getByRole("button", { name: "Verify and sign in" }).click();
  await expect(page).toHaveURL(/\/policies$/u);
  const team = await page.goto("/team");
  expect(team?.status()).toBe(200);
  await expect(page.getByTestId("invite-panel")).toBeVisible();
});

test("the link then says the operator is set up, and offers no form", async ({ page }) => {
  await freshClient(page);
  await page.goto(link);
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "approved_ready");
  await expect(page.getByTestId("founder-seat")).toHaveAttribute("data-kind", "taken");
  await expect(page.getByTestId("founder-seat")).toContainText("is set up");
  await expect(page.getByTestId("claim-button")).toHaveCount(0);
  await expect(page.getByTestId("claim-seed")).toHaveCount(0);
});

test("an application left for a reviewer offers no seat", async ({ page }) => {
  const review = await apply(page, KASPI_FREE_MAIL);
  expect((await provisionedRow(review.ref))?.state).toBe("collecting");
  await page.goto(review.link);
  await expect(page.getByTestId("status-view")).toHaveAttribute("data-kind", "under_review");
  await expect(page.getByTestId("founder-seat")).toHaveCount(0);
  await expect(page.getByTestId("claim-button")).toHaveCount(0);
});

test("evorra_founder reaches no table, and its two functions answer no second seat", async () => {
  for (const table of [
    "tenant_applications",
    "operator_accounts",
    "operator_memberships",
    "memberships",
    "workspaces",
    "audit_events",
    "policy_versions",
  ]) {
    expect(await asFounder(`select 1 from ${table} limit 1`), table).toBe("42501");
  }
  expect(await asFounder(`insert into memberships values ('x', 'y', 'owner')`)).toBe("42501");
  expect(await asFounder(`select * from evorra_founder_candidate('${reference}')`)).toBe("ok");
  // Taken: the candidate is empty, and the seat function writes nothing a second time.
  expect(await founderRowCount(`select * from evorra_founder_candidate('${reference}')`)).toBe(0);
  expect(
    await founderRowCount(
      `select * from evorra_seat_founder('${reference}', 'scrypt$1$1$1$c2FsdA$aGFzaA', decode(repeat('00', 64), 'hex'), now() - interval '7 days')`,
    ),
  ).toBe(0);
  expect(await workspaceCounts(KASPI.slug)).toEqual({ operators: 1, members: 1, policies: 1 });
  // And no other role may call them: EXECUTE is revoked from PUBLIC.
  expect(await asStatus(`select * from evorra_founder_candidate('${reference}')`)).toBe("42501");
});
