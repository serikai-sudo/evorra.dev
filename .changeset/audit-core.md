---
"@mcpshield/audit": minor
"@mcpshield/db": patch
---

Audit core: `createPostgresAuditSink` implements server-factory's `AuditSink` port on the new append-only `audit_events` table (migration `0001_audit_events`: UPDATE/DELETE swallowed by rules, TRUNCATE raises, CHECK constraints, millisecond timestamps) and the always-empty `audit_chain_lock`. Each event, with the database clock taken under the lock, extends an application-side SHA-256 hash chain over RFC 8785 canonical JSON inside one SERIALIZABLE transaction that locks `audit_chain_lock` before its snapshot, so concurrent writers queue instead of forking the chain and the writer needs only SELECT and INSERT on `audit_events`. `verifyAuditChain` recomputes the chain from one read-only snapshot and reports the first gap, broken link, wrong hash, column/payload mismatch or `expectedHead` mismatch; out-of-order timestamps are a soft warning. All failures are `AuditError` codes without values. `drizzle-orm` moves to the pnpm catalog.
