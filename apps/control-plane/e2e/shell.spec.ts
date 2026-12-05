import { expect, test } from "@playwright/test";

/**
 * The shell on a phone and on a desktop, under the admin session this project holds.
 *
 * One `<nav aria-label="Main">` at every width. Below `lg` it is a drawer behind a Menu button;
 * at `lg` and up it is the rail. The same element, so a screen reader and this suite see one
 * navigation landmark either way.
 */

const PHONE = { width: 390, height: 844 };
const NARROWEST = { width: 360, height: 780 };
const DESKTOP = { width: 1280, height: 800 };

test.describe("on a phone", () => {
  test.use({ viewport: PHONE });

  test("the navigation is a drawer behind a Menu button", async ({ page }) => {
    await page.goto("/policies");

    const menu = page.getByRole("button", { name: "Menu" });
    const drawer = page.locator("#app-nav");
    const nav = page.getByRole("navigation", { name: "Main" });
    const activity = nav.getByRole("link", { name: "Activity", exact: true });

    await expect(menu).toBeVisible();
    await expect(menu).toHaveAttribute("aria-expanded", "false");
    await expect(menu).toHaveAttribute("aria-controls", "app-nav");
    await expect(drawer).toHaveAttribute("data-open", "false");
    await expect(activity).toBeHidden();

    await menu.click();
    await expect(drawer).toHaveAttribute("data-open", "true");
    await expect(menu).toHaveAttribute("aria-expanded", "true");
    await expect(activity).toBeVisible();
    // Focus lands inside the drawer, on the control that closes it.
    await expect(page.getByRole("button", { name: "Close navigation" })).toBeFocused();

    // Escape closes it and gives focus back to the button that opened it.
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveAttribute("data-open", "false");
    await expect(activity).toBeHidden();
    await expect(menu).toBeFocused();

    // A link closes it too, and goes where it says.
    await menu.click();
    await activity.click();
    await expect(page).toHaveURL(/\/activity$/);
    await expect(drawer).toHaveAttribute("data-open", "false");
  });

  test("the backdrop closes the drawer", async ({ page }) => {
    await page.goto("/policies");
    await page.getByRole("button", { name: "Menu" }).click();
    const drawer = page.locator("#app-nav");
    await expect(drawer).toHaveAttribute("data-open", "true");
    // The backdrop covers the page to the right of the 272 px drawer.
    await page.mouse.click(PHONE.width - 20, PHONE.height / 2);
    await expect(drawer).toHaveAttribute("data-open", "false");
  });

  test("the skip link is the first thing the keyboard reaches", async ({ page }) => {
    await page.goto("/policies");
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await expect(skip).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/#main$/);
    await expect(page.locator("#main")).toBeFocused();
  });

  test("the operator's address and role are in the drawer, and sign out is a real button", async ({
    page,
  }) => {
    await page.goto("/policies");
    await page.getByRole("button", { name: "Menu" }).click();
    await expect(page.getByTestId("operator-email")).toHaveText("e2e.operator@bank.example");
    await expect(page.getByText("admin", { exact: true })).toBeVisible();
    const signOut = page.getByRole("button", { name: "Sign out" });
    await expect(signOut).toBeVisible();
    const box = await signOut.boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(40);
  });
});

test("no screen scrolls sideways at 360 px", async ({ page }) => {
  await page.setViewportSize(NARROWEST);
  for (const path of [
    "/policies",
    "/policies/new",
    "/policies/1",
    "/policies/1/attacks",
    "/servers/credit-dossier",
    "/evidence/credit-dossier",
    "/governance",
    "/activity",
    "/agents",
  ]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 }), path).toBeVisible();
    const widths = await page.evaluate(() => ({
      page: document.documentElement.scrollWidth,
      viewport: window.innerWidth,
    }));
    expect(widths.page, path).toBeLessThanOrEqual(widths.viewport);
  }
});

test("on a desktop the rail is always there and the Menu button is not", async ({ page }) => {
  await page.setViewportSize(DESKTOP);
  await page.goto("/policies");
  await expect(page.getByRole("button", { name: "Menu" })).toBeHidden();
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav).toBeVisible();
  await expect(nav.getByRole("link", { name: "Activity", exact: true })).toBeVisible();
  // Exactly one main navigation at every width: the drawer is the rail, not a copy of it.
  await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(1);
  // A detail screen names its way back.
  await page.goto("/policies/1");
  await expect(page.getByRole("link", { name: /Policies/ }).first()).toBeVisible();
});

test("a wrong address inside the console is a styled 404 in the shell", async ({ page }) => {
  const response = await page.goto("/servers/nope");
  expect(response?.status()).toBe(404);
  await expect(
    page.getByRole("heading", { level: 1, name: "There is nothing at this address" }),
  ).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});
