import { expect, test, type APIResponse } from "@playwright/test";

/**
 * Hosted mode with Google configured and no register. See `playwright.hosted.config.ts` for what
 * this suite can and cannot prove.
 */

const FAKE = process.env["E2E_FAKE_GOOGLE"] ?? "http://127.0.0.1:3399";
const CLIENT_ID = process.env["E2E_GOOGLE_CLIENT_ID"] ?? "e2e-client";
const CLIENT_SECRET = process.env["E2E_GOOGLE_CLIENT_SECRET"] ?? "e2e-client-secret-never-in-a-url";

const HOSTED_COPY =
  "Reviewer access is self service here. Operators still sign in with a password and a second factor.";
const GOOGLE_FAILED = "Sign in with Google did not complete. Try again, or use your password.";
const STATE = /^[A-Za-z0-9_-]{43}$/u;

function setCookies(response: APIResponse): string[] {
  return response
    .headersArray()
    .filter((header) => header.name.toLowerCase() === "set-cookie")
    .map((header) => header.value);
}

async function fakeCalls(get: (url: string) => Promise<APIResponse>): Promise<string[]> {
  const calls = (await (await get(`${FAKE}/__calls`)).json()) as { readonly path: string }[];
  return calls.map((call) => call.path);
}

test.beforeEach(async ({ request }) => {
  await request.get(`${FAKE}/__reset`);
});

test("the sign in page asks which door first, and the email door is the operator form", async ({
  page,
}) => {
  await page.goto("/signin");
  await expect(page.getByRole("heading", { level: 1, name: "Sign in" })).toBeVisible();
  await expect(page.getByText(HOSTED_COPY, { exact: true })).toBeVisible();
  // All three ways in are offered at once, and none of them is a password field yet.
  await expect(page.getByTestId("google-sign-in")).toHaveText("Continue with Google");
  await expect(page.getByRole("link", { name: "Create an account" })).toHaveAttribute(
    "href",
    "/signin/signup",
  );
  await expect(page.getByRole("button", { name: "Sign in with email" })).toBeVisible();
  await expect(page.getByLabel("Work email")).toHaveCount(0);

  // The operator path is the same form as before, one click in.
  await page.getByRole("button", { name: "Sign in with email" }).click();
  await expect(page.getByLabel("Work email")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue to two-factor" })).toBeVisible();
  // The password is hidden until asked for, and the toggle is a button, not a second field.
  await expect(page.getByLabel("Password")).toHaveAttribute("type", "password");
  await page.getByRole("button", { name: "Show password" }).click();
  await expect(page.getByLabel("Password")).toHaveAttribute("type", "text");
  await expect(page.getByRole("button", { name: "Hide password" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  // Back, and the choice is there again: nothing was navigated.
  await page.getByRole("button", { name: "Back" }).click();
  await expect(page.getByRole("button", { name: "Sign in with email" })).toBeVisible();
  await expect(page.getByTestId("sign-in-problem")).toHaveCount(0);
});

test("the sign up page exists and asks for an address and a long password", async ({ page }) => {
  const response = await page.goto("/signin/signup");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1, name: "Create an account" })).toBeVisible();
  await expect(page.getByLabel("Work email")).toBeVisible();
  await expect(page.getByLabel("Password (12 or more characters)")).toHaveAttribute(
    "minlength",
    "12",
  );
  await expect(page.getByRole("button", { name: "Create account" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/signin");
});

test("starting the flow redirects to Google with PKCE and a signed, scoped, Lax cookie", async ({
  request,
}) => {
  const response = await request.get("/api/auth/google", { maxRedirects: 0 });
  expect(response.status()).toBe(302);
  const location = new URL(response.headers()["location"] ?? "");
  expect(location.origin).toBe(FAKE);
  expect(location.pathname).toBe("/o/oauth2/v2/auth");
  expect(location.searchParams.get("client_id")).toBe(CLIENT_ID);
  expect(location.searchParams.get("redirect_uri")).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/api\/auth\/google\/callback$/u,
  );
  expect(location.searchParams.get("response_type")).toBe("code");
  expect(location.searchParams.get("code_challenge_method")).toBe("S256");
  expect(location.searchParams.get("code_challenge")).toMatch(STATE);
  expect(location.searchParams.get("state")).toMatch(STATE);
  expect(location.toString()).not.toContain(CLIENT_SECRET);

  const cookies = setCookies(response);
  expect(cookies).toHaveLength(1);
  const cookie = cookies[0] ?? "";
  expect(cookie).toMatch(/^evorra_oauth=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+; /u);
  for (const attribute of ["Path=/api/auth/google", "Max-Age=600", "HttpOnly", "SameSite=Lax"]) {
    expect(cookie, attribute).toContain(attribute);
  }
  // Plain http here, so not Secure; behind a proxy that says https, Secure.
  expect(cookie).not.toContain("Secure");
  const forwarded = await request.get("/api/auth/google", {
    maxRedirects: 0,
    headers: { "x-forwarded-proto": "https" },
  });
  expect(setCookies(forwarded)[0]).toContain("; Secure");
  // Two flows, two states.
  const again = new URL(forwarded.headers()["location"] ?? "");
  expect(again.searchParams.get("state")).not.toBe(location.searchParams.get("state"));
});

test("a round trip with no register behind it ends at the sign in page with one sentence", async ({
  page,
  context,
  request,
}) => {
  await page.goto("/signin");
  await page.getByTestId("google-sign-in").click();
  await expect(page).toHaveURL(/\/signin\?google=failed$/u);
  await expect(page.getByTestId("sign-in-problem")).toHaveText(GOOGLE_FAILED);
  await expect(page.getByRole("heading", { level: 1, name: "Sign in" })).toBeVisible();

  const cookies = await context.cookies();
  expect(cookies.find((cookie) => cookie.name === "evorra_oauth")).toBeUndefined();
  expect(cookies.find((cookie) => cookie.name === "evorra_session")).toBeUndefined();
  // Google was asked for consent and for nothing else: without a register the callback stops
  // before the exchange, so the client secret never left the process.
  expect(await fakeCalls((url) => request.get(url))).toEqual(["/o/oauth2/v2/auth"]);
});

test("a callback without the cookie, or with another state, is refused the same way", async ({
  request,
}) => {
  const forged = await request.get(
    `/api/auth/google/callback?code=fake-code-1&state=${"a".repeat(43)}`,
    {
      maxRedirects: 0,
    },
  );
  expect(forged.status()).toBe(303);
  expect(forged.headers()["location"]).toBe("/signin?google=failed");
  expect(
    setCookies(forged).some(
      (cookie) => cookie.startsWith("evorra_oauth=;") && cookie.includes("Max-Age=0"),
    ),
  ).toBe(true);

  // A real cookie from a real start, echoed with a state that is not the one it holds.
  await request.get("/api/auth/google", { maxRedirects: 0 });
  const mismatched = await request.get(
    `/api/auth/google/callback?code=fake-code-1&state=${"b".repeat(43)}`,
    { maxRedirects: 0 },
  );
  expect(mismatched.status()).toBe(303);
  expect(mismatched.headers()["location"]).toBe("/signin?google=failed");
  // Neither the forged callback nor the mismatched one reached Google for anything: the start was
  // fetched without following its redirect, and a callback that fails on the state fetches nothing.
  expect(await fakeCalls((url) => request.get(url))).toEqual([]);

  // Nothing in either answer names what was wrong: the body is empty, and the only headers the
  // route writes are the location and the cleared cookie. (The framework's own `vary` header
  // names its router state and is not ours to judge.)
  for (const response of [forged, mismatched]) {
    const ours = response
      .headersArray()
      .filter((header) => ["location", "set-cookie"].includes(header.name.toLowerCase()))
      .map((header) => header.value)
      .join("\n");
    const serialised = `${await response.text()}\n${ours}`;
    for (const literal of ["state", "verifier", "token", CLIENT_SECRET, "DATABASE", "cookie"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  }
});

test("the sign up form with no register behind it creates nobody and says so", async ({
  page,
  context,
}) => {
  await page.goto("/signin/signup");
  await page.getByLabel("Work email").fill("newcomer@demo.example");
  await page.getByLabel("Password (12 or more characters)").fill("a long enough password");
  await page.getByRole("button", { name: "Create account" }).click();
  // Plain words for the person at the form: no key names, no variable names.
  await expect(page.getByTestId("sign-in-problem")).toHaveText(
    "Sign-in is switched off on this deployment: it is not fully set up yet. Ask the administrator who runs it.",
  );
  await expect(page).toHaveURL(/\/signin\/signup$/u);
  expect(
    (await context.cookies()).find((cookie) => cookie.name === "evorra_session"),
  ).toBeUndefined();
});

test("both routes take GET only", async ({ request }) => {
  for (const path of ["/api/auth/google", "/api/auth/google/callback"]) {
    const response = await request.post(path, { maxRedirects: 0 });
    expect(response.status(), path).toBe(405);
    expect(response.headers()["allow"], path).toBe("GET");
  }
});
