---
"@mcpshield/identity": patch
---

Export the `OperatorSecretsPort` type.

`OperatorAuthFromEnvResult` already carried a field of this type, so a consumer could hold the
value but could not name it. Nothing else changes.
