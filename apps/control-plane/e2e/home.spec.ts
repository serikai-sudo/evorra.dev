import { expect, test } from "@playwright/test";

test("an operator sees every screen framed by the same navigation", async ({ page }) => {
  await page.goto("/policies");
  const nav = page.getByRole("navigation", { name: "Main" });
  // This suite holds an admin session, so every item is there.
  for (const label of [
    "Policies",
    "Servers",
    "Evidence",
    "Agents",
    "Governance",
    "Team",
    "Activity",
    "Docs",
  ]) {
    await expect(nav.getByRole("link", { name: label, exact: true })).toBeVisible();
  }
  // The address is also the text of its tooltip, so it is addressed by its test id, not by text.
  await expect(page.getByTestId("operator-email")).toHaveText("e2e.operator@bank.example");
  await expect(page.getByText("admin", { exact: true })).toBeVisible();

  await nav.getByRole("link", { name: "Activity", exact: true }).click();
  await expect(page).toHaveURL(/\/activity$/);
});

test("policies: the register, and no sample policies when there is no database", async ({
  page,
}) => {
  await page.goto("/policies");

  await expect(page.getByRole("heading", { level: 1, name: "Policies" })).toBeVisible();
  // This suite runs with no DATABASE_URL, so the register cannot be read. The screen has to say
  // that rather than fall back to the four demo policies it used to show: a list of rules the
  // bank never approved is worse than an empty one.
  await expect(
    page.getByRole("heading", { name: "The policy register is unavailable" }),
  ).toBeVisible();
  await expect(page.getByTestId("policy-row")).toHaveCount(0);
  await expect(page.getByTestId("demo-notice")).toHaveCount(0);

  // The session this suite holds is an admin, so the write action is in the HTML.
  await expect(page.getByRole("link", { name: "+ New policy" })).toBeVisible();
  // Nothing has called /api/mcp, so the pill says so instead of claiming the endpoint is down.
  await expect(page.getByText("api · not started")).toBeVisible();
});

test("write a policy: vocabulary, then a real check that stops all 20 attacks", async ({
  page,
}) => {
  await page.goto("/policies/new");

  await expect(page.getByRole("heading", { level: 1, name: "Write a policy" })).toBeVisible();
  const vocabulary = page.getByRole("complementary", { name: "Your vocabulary" });
  await expect(vocabulary).toContainText("Read credit dossier");
  await expect(vocabulary).toContainText("credit-dossier-read");
  await expect(vocabulary).toContainText("Branches · 42");

  // No verdict and no propose button before a check has run.
  await expect(page.getByText("All 20 stopped")).toHaveCount(0);
  await expect(page.getByTestId("propose-button")).toHaveCount(0);

  await page.getByRole("button", { name: "Check and build" }).click();
  await expect(page.getByText("All 20 stopped")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("rule-card")).toHaveCount(3);
  await expect(page.getByTestId("attack-tile")).toHaveCount(6);
  await expect(page.getByText("4 of 4 stopped")).toHaveCount(2);
  await expect(page.getByTestId("propose-button")).toBeVisible();
});

test("proposing with no register configured records nothing and says so", async ({ page }) => {
  await page.goto("/policies/new");
  await page.getByRole("button", { name: "Check and build" }).click();
  await expect(page.getByTestId("propose-button")).toBeVisible({ timeout: 60_000 });

  // This suite runs with no DATABASE_URL. The press must come back saying nothing was recorded,
  // not redirect to a list that would then have nothing in it.
  await page.getByTestId("propose-button").click();
  await expect(page.getByTestId("propose-result")).toContainText("Nothing was recorded", {
    timeout: 60_000,
  });
  await expect(page).toHaveURL(/\/policies\/new$/);
});

test("one version: unavailable without a register, 404 for a number the register cannot hold", async ({
  page,
}) => {
  // A version that cannot be read is not a version that does not exist, and the screen says which.
  await page.goto("/policies/1");
  await expect(
    page.getByRole("heading", { name: "The policy register is unavailable" }),
  ).toBeVisible();

  for (const path of ["/policies/0", "/policies/01", "/policies/abc", "/policies/1.0"]) {
    const response = await page.goto(path);
    expect(response?.status(), path).toBe(404);
  }

  // A tab of the version answers the same way, once: the layout says the register is
  // unavailable, the tab renders nothing under it, and there is no tab bar to a version that
  // cannot be read.
  const attacks = await page.goto("/policies/1/attacks");
  expect(attacks?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "The policy register is unavailable" }),
  ).toHaveCount(1);
  await expect(page.getByRole("navigation", { name: "Policy version" })).toHaveCount(0);
  await expect(page.getByTestId("attacks-state")).toHaveCount(0);
  const unknownTab = await page.goto("/policies/1/nope");
  expect(unknownTab?.status()).toBe(404);
});

test("live server: no sample calls and no fingerprint nobody computed", async ({ page }) => {
  await page.goto("/servers/credit-dossier");

  await expect(page.getByRole("heading", { level: 1, name: "Credit dossier" })).toBeVisible();

  // This suite runs with no DATABASE_URL, so the composition cannot be built and the chain cannot
  // be read. Both have to say so: the seven demo decisions and the demo fingerprint are gone, and
  // nothing stands in for them.
  await expect(page.getByTestId("decision-row")).toHaveCount(0);
  await expect(page.getByText("The audit chain is unavailable")).toBeVisible();
  await expect(page.getByTestId("audit-card")).toContainText("The chain is unavailable");
  await expect(page.getByTestId("audit-card")).not.toContainText("8f3a2c91");

  // The four mechanisms are named either way, and none of them is claimed as configured.
  await expect(page.getByTestId("mechanism")).toHaveCount(4);
  await expect(page.locator('[data-testid="mechanism"][data-configured="yes"]')).toHaveCount(0);
  await expect(page.getByTestId("not-serving-note")).toBeVisible();

  // The controls that have nothing behind them say so rather than looking available.
  await expect(page.getByRole("button", { name: "Pause the endpoint" })).toHaveAttribute(
    "aria-disabled",
    "true",
  );

  await page.getByRole("button", { name: "Pause the feed" }).click();
  await expect(page.getByRole("button", { name: "Resume the feed" })).toBeVisible();
});

test("live server: a build that refused is not reported as a build in progress", async ({
  page,
}) => {
  // With no DATABASE_URL the build fails on its first step and the result is kept for the life of
  // the process, so the endpoint is never coming. Saying "being built" on every two-second refresh
  // would be a promise this deployment cannot keep.
  await page.goto("/servers/credit-dossier");

  const detail = page.getByTestId("endpoint-detail");
  await expect(detail).toBeVisible();
  await expect(detail).toContainText("A refresh will not change this");
  await expect(page.getByText("cannot start")).toBeVisible();
  await expect(page.getByText("The endpoint could not be built")).toBeVisible();

  // And it names the step that refused, without naming the variable at fault.
  await expect(detail).toContainText("no database is configured");
  await expect(detail).not.toContainText("DATABASE_URL");
});

test("report for the regulator: no report, and nothing standing in for one", async ({ page }) => {
  await page.goto("/evidence/credit-dossier");

  await expect(
    page.getByRole("heading", { level: 1, name: "Report for your regulator" }),
  ).toBeVisible();

  // This suite has no DATABASE_URL, so no composition can come up and no passport can be built.
  // The screen says so. What it must not do is show the six documents, the 184 KB, the zip, the
  // PDF, the verify.sh or the REPORT VERIFIED verdict that the fixture used to invent.
  await expect(page.getByText("No report has been built")).toBeVisible();
  await expect(page.getByText("none built")).toBeVisible();
  for (const invented of ["REPORT VERIFIED", "184 KB", "verify.sh", "summary.pdf", ".zip"]) {
    await expect(page.getByText(invented, { exact: false }), invented).toHaveCount(0);
  }
  await expect(page.getByTestId("domain")).toHaveCount(0);
  await expect(page.getByTestId("download")).toHaveCount(0);

  // The build button is in the HTML for this admin session, because building is an operator's act.
  await expect(page.getByTestId("build-passport")).toBeVisible();
});

test("unknown or malformed ids are 404", async ({ page }) => {
  for (const path of ["/servers/nope", "/evidence/nope", "/servers/Credit%20Dossier"]) {
    const response = await page.goto(path);
    expect(response?.status(), path).toBe(404);
  }
});
