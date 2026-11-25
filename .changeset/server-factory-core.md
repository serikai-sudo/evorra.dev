---
"@mcpshield/server-factory": minor
---

Policy-enforced MCP server core: `createPolicyEnforcedMcpServer(config)` turns a compiled `{ policies, schema }` bundle, a tool vocabulary, the PDP and three ports (upstream executor, principal resolver, audit sink) into an `McpServer` from `@modelcontextprotocol/server@2.4.0`. Every `tools/call` is authorized by the PDP and audited (write-ahead, with agent, on-behalf-of user and a SHA-256 digest of the evaluated arguments) before the upstream runs with a hard timeout and client cancellation; every failure mode is a deny or `isError` with one of three fixed texts, and an unknown tool is indistinguishable from a forbidden one. `tools/list` shows the tools granted by a matching `permit` head. The bundle must pass `pdp.validate` at construction.
