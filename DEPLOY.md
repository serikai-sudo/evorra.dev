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

## What works unauthenticated

The public landing (`/`), the documentation (`/docs`) and the sign-in pages render with no backend
at all. Everything behind the sidebar needs an operator session, which needs the operator keys and
`DATABASE_URL` above.
