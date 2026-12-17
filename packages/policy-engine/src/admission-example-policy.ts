/**
 * Hand-written example admission policy over the admission schema v1: approve only when the
 * licensing registry found the BIN, the sanctions list did not, and the contact address is on
 * neither the free-webmail nor the disposable list. Every other outcome — including `inconclusive`,
 * `error`, `unknown` and any value the collectors do not emit — is a deny.
 *
 * A deny is not a refusal: the orchestrator declines automatically only on a sanctions match, so a
 * free or throwaway contact sends the application to a person rather than turning it away.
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
  principal.ofacOutcome == "no_match" &&
  principal.emailDomainOutcome == "corporate"
};`;
