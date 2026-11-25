---
"@mcpshield/api": patch
"@mcpshield/control-plane": patch
"@mcpshield/policy-engine": patch
"@mcpshield/ui": patch
"@mcpshield/config": patch
---

Rebrand user-visible text to evorra.dev: control-plane title and heading, package descriptions, the header comment of the generated v1 authorization schema (`// evorra authorization model v1 …`, visible in compiled bundles and evidence), and internal labels. The internal package namespace `@mcpshield/*`, the `MCPSHIELD_*` environment variables and the local Compose project name `mcpshield-db` are unchanged.
