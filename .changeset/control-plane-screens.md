---
"@mcpshield/control-plane": minor
"@mcpshield/ui": minor
"@mcpshield/db": patch
---

Control plane: the four MVP screens of the approved design. `/policies` lists policies, `/policies/new` compiles a plain-English rule with the real policy-compiler and attacks the result with the real security gate (server actions, `useActionState`), `/servers/[id]` shows a live server with a feed refreshed through `router.refresh()`, and `/evidence/[id]` shows the regulator report; `/` redirects to `/policies`, `/activity` is a placeholder. Loaders say where data comes from: fixtures only when a backend is not configured or not built yet (pages then show "Demo data"); a configured backend that fails is "unavailable", never a fixture. The audit card reads the live hash-chain head and runs `verifyAuditChain` when `DATABASE_URL` is set. UI: `tokens.css` is rewritten as a deny-by-default Tailwind `@theme` palette (20 design colours, no default palette, no dark variant) with serif/sans/mono stacks, `typography.css` self-hosts Inter, Instrument Serif and JetBrains Mono (latin subset, `@fontsource`, no CDN), and `styles/index.css` imports both; the package exports `./styles/*.css`. `@mcpshield/db`: `createDatabase` listens for pool `error` events, so an idle connection dropped by a database restart no longer crashes the process (queries still fail and are reported by their callers).
