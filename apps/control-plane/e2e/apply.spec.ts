import { expect, test } from "@playwright/test";

/**
 * The public application form, seen by a visitor with no session on a deployment with no
 * database. The form must be complete without a register behind it; sending it must say plainly
 * that nothing was recorded, and must never claim a reference it does not have.
 */

test("/apply is public: one heading, the five fields of the artboard, a submit", async ({
  page,
}) => {
  const response = await page.goto("/apply");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Apply for a workspace");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

  await expect(page.getByLabel("Contact email")).toBeVisible();
  await expect(page.getByLabel("Organization legal name")).toBeVisible();
  await expect(page.getByLabel("Country", { exact: true })).toHaveValue("KZ");
  await expect(page.getByLabel("Registration identifier")).toBeVisible();
  await expect(page.getByLabel("Requested workspace address")).toBeVisible();
  await expect(page.getByTestId("apply-submit")).toHaveText("Submit application");
  await expect(page.getByTestId("apply-steps").getByRole("listitem")).toHaveCount(4);
});

test("the register choice switches the identifier, and Other… opens a typed country", async ({
  page,
}) => {
  await page.goto("/apply");
  const register = page.getByRole("radiogroup", { name: "Register" });
  const identifier = page.getByLabel("Registration identifier");

  await expect(register.getByRole("radio", { name: "Kazakh BIN" })).toBeChecked();
  await expect(identifier).toHaveAttribute("inputmode", "numeric");
  await register.getByText("Other jurisdiction").click();
  await expect(register.getByRole("radio", { name: "Other jurisdiction" })).toBeChecked();
  await expect(identifier).toHaveAttribute("inputmode", "text");

  const other = page.getByTestId("apply-country-other");
  await expect(other).toBeHidden();
  await page.getByLabel("Country", { exact: true }).selectOption("other");
  await expect(other).toBeVisible();
  await other.fill("xk");
  await expect(other).toHaveValue("XK");
});

test("sending it without a register says nothing was recorded, and keeps what was typed", async ({
  page,
}) => {
  await page.goto("/apply");
  await page.getByLabel("Contact email").fill("founder@acme-bank.kz");
  await page.getByLabel("Organization legal name").fill("Acme Bank JSC");
  await page.getByLabel("Registration identifier").fill("971240001315");
  await page.getByLabel("Requested workspace address").fill("acme-bank");
  await page.getByTestId("apply-submit").click();

  await expect(page.getByTestId("apply-unavailable")).toContainText("Nothing was recorded");
  await expect(page.getByTestId("apply-reference")).toHaveCount(0);
  await expect(page.getByLabel("Organization legal name")).toHaveValue("Acme Bank JSC");
});
