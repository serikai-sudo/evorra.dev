import type { AuditErrorCode } from "./types";

/**
 * The only error the audit package throws. The message is the code alone: never event values,
 * SQL text or driver messages (drizzle's query errors embed the statement and its parameters).
 */
export class AuditError extends Error {
  public readonly code: AuditErrorCode;

  public constructor(code: AuditErrorCode) {
    super(code);
    this.name = "AuditError";
    this.code = code;
  }
}
