import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

/**
 * A stand-in for Google's three OpenID Connect endpoints, on loopback, for the hosted e2e suites.
 *
 * It is strict where Google is strict — PKCE S256 over the verifier, the client secret on the
 * token exchange, a code redeemable once, a bearer token on userinfo — so a server that passes
 * here would pass Google, and it adds three control endpoints no real provider has: `/__control`
 * chooses the address and its verified flag the next userinfo answers with, `/__calls` lists what
 * the server asked for, `/__reset` clears both. Started by `playwright.hosted*.config.ts`:
 *
 *   node --experimental-strip-types e2e/fake-google.ts
 *
 * Never a dependency of anything that ships; the override that points the server here is refused
 * for any host but loopback.
 */

const PORT = Number.parseInt(process.env["FAKE_GOOGLE_PORT"] ?? "3399", 10);
const CLIENT_ID = process.env["FAKE_GOOGLE_CLIENT_ID"] ?? "e2e-client";
const CLIENT_SECRET = process.env["FAKE_GOOGLE_CLIENT_SECRET"] ?? "e2e-client-secret";
const MAX_BODY = 65_536;
const DEFAULT_PERSONA = { email: "visitor@demo.example", verified: true };

type Issued = { readonly challenge: string; readonly redirectUri: string };
type Persona = { readonly email: string; readonly verified: boolean };
type Call = { readonly method: string; readonly path: string };

const codes = new Map<string, Issued>();
const tokens = new Set<string>();
const calls: Call[] = [];
let persona: Persona = DEFAULT_PERSONA;
let counter = 0;

function equal(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  return left.length === right.length && timingSafeEqual(left, right);
}

function reply(
  res: ServerResponse,
  status: number,
  body: string,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "cache-control": "no-store",
    ...headers,
  });
  res.end(body);
}

function replyJson(res: ServerResponse, status: number, body: unknown): void {
  reply(res, status, JSON.stringify(body), { "content-type": "application/json" });
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY) {
        req.destroy();
        reject(new Error("body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", reject);
  });
}

/** The consent screen, without the screen: back to the server at once with a code. */
function authorize(url: URL, res: ServerResponse): void {
  const params = url.searchParams;
  const state = params.get("state");
  const challenge = params.get("code_challenge");
  const redirectUri = params.get("redirect_uri");
  if (
    params.get("response_type") !== "code" ||
    params.get("client_id") !== CLIENT_ID ||
    params.get("code_challenge_method") !== "S256" ||
    state === null ||
    challenge === null ||
    redirectUri === null ||
    !(params.get("scope") ?? "").split(" ").includes("openid")
  ) {
    reply(res, 400, "bad authorize request");
    return;
  }
  counter += 1;
  const code = `fake-code-${String(counter)}`;
  codes.set(code, { challenge, redirectUri });
  const back = new URL(redirectUri);
  back.searchParams.set("code", code);
  back.searchParams.set("state", state);
  res.writeHead(302, { location: back.toString(), "cache-control": "no-store" });
  res.end();
}

async function token(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const form = new URLSearchParams(await readBody(req));
  const code = form.get("code") ?? "";
  const issued = codes.get(code);
  const challenge = createHash("sha256")
    .update(form.get("code_verifier") ?? "", "ascii")
    .digest("base64url");
  if (
    issued === undefined ||
    form.get("grant_type") !== "authorization_code" ||
    !equal(form.get("client_id") ?? "", CLIENT_ID) ||
    !equal(form.get("client_secret") ?? "", CLIENT_SECRET) ||
    form.get("redirect_uri") !== issued.redirectUri ||
    !equal(challenge, issued.challenge)
  ) {
    replyJson(res, 400, { error: "invalid_grant" });
    return;
  }
  codes.delete(code);
  const access = `fake-token-${code}`;
  tokens.add(access);
  replyJson(res, 200, { access_token: access, token_type: "Bearer", expires_in: 3600 });
}

function userinfo(req: IncomingMessage, res: ServerResponse): void {
  const header = req.headers.authorization ?? "";
  const access = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  if (!tokens.has(access)) {
    replyJson(res, 401, { error: "invalid_token" });
    return;
  }
  replyJson(res, 200, {
    sub: `g-${createHash("sha256").update(persona.email, "utf8").digest("hex").slice(0, 16)}`,
    email: persona.email,
    email_verified: persona.verified,
  });
}

function control(url: URL, res: ServerResponse): void {
  switch (url.pathname) {
    case "/__control": {
      const email = url.searchParams.get("email");
      if (email !== null) {
        persona = { email, verified: url.searchParams.get("verified") !== "0" };
      }
      reply(res, 204, "");
      return;
    }
    case "/__calls":
      replyJson(res, 200, calls);
      return;
    case "/__reset":
      calls.length = 0;
      persona = DEFAULT_PERSONA;
      reply(res, 204, "");
      return;
    default:
      reply(res, 404, "not found");
  }
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", `http://127.0.0.1:${String(PORT)}`);
  const method = req.method ?? "GET";
  if (url.pathname.startsWith("/__")) {
    control(url, res);
    return;
  }
  if (url.pathname === "/healthz") {
    reply(res, 200, "ok");
    return;
  }
  calls.push({ method, path: url.pathname });
  if (method === "GET" && url.pathname === "/o/oauth2/v2/auth") {
    authorize(url, res);
    return;
  }
  if (method === "POST" && url.pathname === "/token") {
    token(req, res).catch(() => {
      replyJson(res, 400, { error: "invalid_request" });
    });
    return;
  }
  if (method === "GET" && url.pathname === "/v1/userinfo") {
    userinfo(req, res);
    return;
  }
  reply(res, 404, "not found");
});

server.listen(PORT, "127.0.0.1", () => {
  process.stdout.write(`fake google listening on 127.0.0.1:${String(PORT)}\n`);
});
