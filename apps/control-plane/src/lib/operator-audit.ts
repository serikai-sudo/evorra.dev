import {
  buildOperatorEvent,
  createOperatorAuditWriter,
  type OperatorOutcome,
} from "@mcpshield/audit";
import { sharedDatabase } from "./backend";
import { listWorkspaceAccess } from "./workspace-access";

/**
 * Operator actions go into the same hash chain as an agent's tool calls, in the order they
 * happened. One deployment has one tamper-evident log, so "who approved this policy" and "which
 * agent read that dossier" can be read against each other; two journals could not have shown it.
 *
 * `outcome` is a closed set. A record says a login failed and nothing more, because free text in
 * a signed trail is free text an attacker chose.
 */

export type LoginOutcome = Extract<
  OperatorOutcome,
  "success" | "invalid_credentials" | "invalid_totp" | "rate_limited"
>;

/**
 * Appends one login record. Never throws: a chain that cannot be written must not turn a wrong
 * password into a server error, which would tell the caller more than the right answer does. The
 * failure is reported on stderr as one line with a code and no values.
 */
export async function recordLogin(
  databaseUrl: string,
  operatorSub: string,
  outcome: LoginOutcome,
  selectedWorkspace?: string,
): Promise<void> {
  try {
    const access = await listWorkspaceAccess(
      sharedDatabase(databaseUrl),
      operatorSub,
      selectedWorkspace,
    );
    const [workspace] = access;
    if (access.length !== 1 || !workspace) {
      process.stderr.write(`${JSON.stringify({ authentication: outcome })}\n`);
      return;
    }
    const db = sharedDatabase(databaseUrl, workspace.workspaceId);
    const writer = createOperatorAuditWriter({ db, timeoutMs: 5_000 });
    await writer.record(buildOperatorEvent({ kind: "operator_login", operatorSub, outcome }));
  } catch {
    process.stderr.write(`${JSON.stringify({ audit_login_write_failed: true })}\n`);
  }
}
