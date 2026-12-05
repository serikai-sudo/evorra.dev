# Hosting the control plane on Vercel

Only **`apps/control-plane`** (the Next.js console) is a Vercel web app. `apps/api` is a NestJS
backend (`node dist/main.js`) and is **not** a Vercel deployment — a Vercel project pointed at it
will always fail, which is what the "`evorra.dev-api` could not be completed" email means. Ignore
or delete that project.

## Vercel project settings for the control plane

In the Vercel project (**Settings → General**):

- **Root Directory:** `apps/control-plane` (enable "Include files outside the Root Directory" so
  the pnpm workspace at the repo root is installed).
- **Node.js Version:** **24.x**. This is not optional: `.npmrc` sets `engine-strict=true` and the
  root `package.json` requires `node >=24.11 <25`, so an older Node fails `pnpm install` before the
  build starts. This is the most likely cause of a failed control-plane deployment.
- **Framework Preset:** Next.js (auto-detected).

`apps/control-plane/vercel.json` already overrides the install and build commands so they run from
the workspace root and build the PEP worker bundle (which is git-ignored) before `next build`. You
do not need to set them in the dashboard.

## Environment variables

The screens degrade honestly without any of these — a loader with no backend reads "unavailable",
never demo data — so the site builds and runs with **none** set. Add them to turn features on:

| Variable                                                                                                                             | Turns on                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------- |
| `DATABASE_URL`                                                                                                                       | Policies, Governance, Activity, Agents (reads Postgres)                 |
| `MCPSHIELD_EVIDENCE_PRIVATE_KEY`, `MCPSHIELD_EVIDENCE_PUBLIC_KEY`                                                                    | Signing and the Evidence report                                         |
| `MCPSHIELD_IDENTITY_PUBLIC_KEY`, `MCPSHIELD_IDENTITY_AUDIENCE`, `MCPSHIELD_IDENTITY_TRUSTED_ISSUERS`                                 | The live `/api/mcp` server                                              |
| `MCPSHIELD_OPERATOR_SESSION_KEY`, `MCPSHIELD_OPERATOR_AUDIENCE`, `MCPSHIELD_OPERATOR_TRUSTED_ISSUERS`, `MCPSHIELD_OPERATOR_TOTP_KEY` | Operator sign in, MFA, RBAC, approvals                                  |
| `MCPSHIELD_PEP_WORKER_PATH`                                                                                                          | Absolute path to `packages/pep/dist/worker.mjs` for the live PDP worker |

See `.env.example` for every variable and its format. Never commit real values; set them in the
Vercel dashboard. The database (Postgres) and the in-process Cedar worker are not something Vercel's
serverless runtime hosts well — the console is designed to run in a bank's own air-gapped
environment, and Vercel is for the public landing and the read-only screens.

## Two sign-in modes

The console has one register (`operator_accounts`, keyed by the canonical e-mail address) and two
front doors to it.

**Operator mode** is the default and the only mode a bank's deployment runs. Operator accounts are
created by an admin (invite, or `pnpm seed:admin`), sign in with a password and a TOTP code, and the
process makes no request to anyone. Nothing below is read; `/signin/signup` is a 404 and
`/api/auth/google` redirects to `/signin`.

**Hosted mode** is the public demo. Set `AUTH_PUBLIC_SIGNUP=1` (the literal `1`) and the sign-in page
also offers "Continue with Google" (when the three `GOOGLE_*` variables are set) and e-mail
self-signup at `/signin/signup`. Both create accounts with exactly the `reviewer` role and no second
factor; operator accounts keep both factors, and an operator's address can be taken over by neither
path. Any hosted variable that is set but malformed puts the process back in operator mode.

| Variable                                                          | Purpose                                                                                                       |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `AUTH_PUBLIC_SIGNUP`                                              | Exactly `1` turns hosted mode on; anything else, or unset, is operator mode                                   |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | "Continue with Google". All three or none. The redirect URI is `https://<your host>/api/auth/google/callback` |
| `AUTH_SIGNUP_ALLOWED_DOMAINS`                                     | Optional comma-separated list; set, both self-service paths refuse an address outside these domains           |

### The one manual step: a Google OAuth client

1. In the Google Cloud console open **APIs & Services → Credentials → Create credentials → OAuth
   client ID**, application type **Web application**.
2. Under **Authorized redirect URIs** add `https://<your host>/api/auth/google/callback` — the exact
   origin Vercel serves the console at, nothing else.
3. Copy the client ID and secret into the Vercel project's environment as `GOOGLE_CLIENT_ID` and
   `GOOGLE_CLIENT_SECRET`, set `GOOGLE_REDIRECT_URI` to the same URI you added in step 2, and set
   `AUTH_PUBLIC_SIGNUP=1`. Redeploy.

Hosted mode also needs `DATABASE_URL` (the register) and the four `MCPSHIELD_OPERATOR_*` variables
(the session is the same signed token an operator gets). Without a register the Google round trip
and the sign-up form end at the sign-in page with a generic message and create nobody.

## What works unauthenticated

The public landing (`/`), the documentation (`/docs`) and the sign-in pages render with no backend
at all. Everything behind the sidebar needs an operator session, which needs the operator keys and
`DATABASE_URL` above.
