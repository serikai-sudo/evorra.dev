---
"@mcpshield/control-plane": patch
"@mcpshield/ui": patch
---

The activity screen reads the audit chain, and the last first-design route is gone.

`/activity` showed "Coming soon" on the legacy palette. It now reads `audit_events` on the shell:
a table of the newest entries, newest first, with each payload in a drawer; three metric tiles for
the chain head, the last signed checkpoint and the verify action; and the verify button, which
runs the real `verifyAuditChain`. An agent's tool call and an operator's login or approval sit in
the one chain, in the order they happened. No fixture: with no database the screen says the log is
unavailable.

With the rewrite go the last readers of `page-footer.tsx` and `health-indicator.tsx`, the
`API_URL`/`readControlPlaneEnv` pair they needed, and the first design's `ink-900`, `ink-600`,
`font-serif`, `--color-success` and `--color-destructive` tokens.
