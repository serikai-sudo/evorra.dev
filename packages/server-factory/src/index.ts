/**
 * @mcpshield/server-factory — a compiled policy bundle becomes an MCP server.
 * Every `tools/call` passes the PDP and the audit sink before the upstream runs; responses
 * never describe the policy.
 */
export {
  createPolicyEnforcedMcpServer,
  RESPONSE_TEXT,
  ServerFactoryError,
  type ServerFactoryConfigField,
} from "./factory";
export type {
  AgentPrincipal,
  AuditEvent,
  AuditSink,
  AuthorizeDenyCode,
  McpContentItem,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  RequestContext,
  ResolvedPrincipal,
  ToolSpec,
  ToolVocabulary,
  UpstreamErrorCode,
  UpstreamToolExecutor,
  UpstreamToolResult,
  UserPrincipal,
} from "./types";
