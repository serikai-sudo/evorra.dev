/**
 * The one thing a writer may read off a failed query.
 *
 * A `DrizzleQueryError` puts the SQL and its bound parameters in its message, and the driver's
 * `detail` puts the offending row in its own, so an error from this layer must never reach a
 * screen, a log line or a result code by its text. The SQLSTATE is five characters of class, which
 * is all a caller needs to tell an integrity violation from a database that is down.
 *
 * Shared because every writer needs exactly this and a second copy would be a second chance for
 * one of them to read something else.
 */
export function sqlStateOf(error: unknown): string | undefined {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const code: unknown = Object.getOwnPropertyDescriptor(current, "code")?.value;
    if (typeof code === "string") {
      return code;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}
