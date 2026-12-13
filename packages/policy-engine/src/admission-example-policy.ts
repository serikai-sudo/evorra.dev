/**
 * Hand-written example admission policy over the admission schema v1: approve only when the
 * licensing registry found the BIN and the sanctions list did not. Every other outcome — including
 * `inconclusive`, `error`, `unknown` and any value the collectors do not emit — is a deny.
 *
 * It is an example and a test fixture, not a compiled artifact: a natural-language compiler for
 * admission policies is separate work.
 */
export const ADMISSION_EXAMPLE_POLICY = `permit (
  principal is Application,
  action == Action::"approveAdmission",
  resource is Platform
) when {
  principal.kzBvuOutcome == "match" &&
  principal.ofacOutcome == "no_match"
};`;
