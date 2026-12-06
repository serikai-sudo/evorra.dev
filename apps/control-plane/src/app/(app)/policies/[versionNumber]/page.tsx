import { workspacePage } from "@/lib/workspace-request";
import { Card } from "@mcpshield/ui/components/card";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { utcInstant, type PolicyDetail } from "@/lib/policies";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version" };

/**
 * The Rule tab, the index of the version hub: the rule as it was written and what a regulator can
 * match against a signed version. The header and the tab bar come from the layout; a 404 and the
 * unavailable register are settled there too, so this page either has a version or renders nothing.
 */
async function PolicyVersionPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  const found = await loadVersionTab(params);
  if (found === undefined) {
    return null;
  }
  return <Detail policy={found.policy} endpointStarted={found.endpointStarted} />;
}

function enforcement(
  policy: PolicyDetail,
  endpointStarted: boolean,
): { readonly value: string; readonly tone: "ok" | "ink"; readonly hint: string } {
  if (policy.deployedServer !== undefined) {
    return {
      value: policy.deployedServer,
      tone: "ok",
      hint: "this version's IR is what the endpoint compiles against",
    };
  }
  return endpointStarted
    ? { value: "no", tone: "ink", hint: "the endpoint is serving another policy" }
    : { value: "unknown", tone: "ink", hint: "the endpoint has not been built in this process" };
}

/**
 * The endpoint is enforcing a version nobody has approved.
 *
 * Reachable today because the endpoint compiles its policy from the application's own sample rule
 * and not from the register, so an IR address can match a row the moment it is proposed. Saying so
 * is the point: it is the gap between what the register has agreed and what the endpoint is doing.
 */
function enforcedWithoutApproval(policy: PolicyDetail): boolean {
  return policy.deployedServer !== undefined && policy.status !== "deployed";
}

function Detail({
  policy,
  endpointStarted,
}: {
  readonly policy: PolicyDetail;
  readonly endpointStarted: boolean;
}): JSX.Element {
  const enforced = enforcement(policy, endpointStarted);
  return (
    <div className="flex flex-col gap-6 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <div className="grid gap-4 sm:grid-cols-3">
        <MetricTile
          label="Four eyes"
          value={policy.approverSub === undefined ? "one of two" : "complete"}
          tone={policy.approverSub === undefined ? "accent" : "ok"}
          hint={
            policy.approverSub === undefined
              ? "proposed, not yet approved"
              : "author and approver are different people"
          }
        />
        {/*
         * "recorded", not "valid", and no green. Nothing on this screen checks the signature:
         * it reads the two columns and says they are filled. Verifying it is what
         * `verifyPolicyVersion` does, over a signed artifact, with the deployment's key.
         */}
        <MetricTile
          label="Signature"
          value={policy.signed ? "recorded" : "none"}
          tone="ink"
          hint={
            policy.signatureKeyId === undefined
              ? "signed on approval"
              : `key ${policy.signatureKeyId.slice(0, 8)} · not verified here`
          }
        />
        <MetricTile
          label="Enforced now"
          value={enforced.value}
          tone={enforced.tone}
          hint={enforced.hint}
        />
      </div>

      <Card>
        <MonoLabel>The rule, as it was written</MonoLabel>
        {/*
         * The register does not constrain this column, so the text is rendered as text and
         * never as markup, and `policies.ts` strips the invisible characters out of the name.
         * Pre-wrap keeps the operator's own line breaks without letting them become layout.
         */}
        <p className="mt-3 max-w-[80ch] text-body-lg whitespace-pre-wrap text-ink-strong">
          {policy.requirementText}
        </p>
      </Card>

      <Card>
        <MonoLabel className="mb-2">What a regulator can match</MonoLabel>
        <Facts layout="rows">
          <Fact label="Requirement digest" mono copy={policy.requirementHash} row>
            {policy.requirementHash}
          </Fact>
          <Fact label="IR address" mono copy={`ir-${policy.irHash}`} row>
            ir-{policy.irHash}
          </Fact>
          <Fact label="Cedar bundle digest" mono copy={policy.bundleDigest} row>
            {policy.bundleDigest}
          </Fact>
          <Fact label="Proposed by" row>
            {policy.authorSub}
          </Fact>
          <Fact label="Proposed at" row>
            {utcInstant(policy.createdAt)}
          </Fact>
          <Fact label="Approved by" row>
            {policy.approverSub ?? "Not yet approved"}
          </Fact>
          <Fact label="Approved at" row>
            {utcInstant(policy.approvedAt)}
          </Fact>
          <Fact label="Signing key" mono row>
            {policy.signatureKeyId ?? "–"}
          </Fact>
        </Facts>
        <p className="mt-4 border-t border-line-soft pt-4 text-sm text-ink-muted">
          The three digests are what a signed policy version covers. The requirement digest is
          computed from the text above, so a regulator holding their own copy of the rule can check
          it matches without this screen handing them the text.
        </p>
      </Card>

      {policy.signed ? null : (
        <Card>
          <h2 className="font-display text-h3 font-bold text-ink-strong">
            Not approved, so not signed
          </h2>
          <p className="mt-2 max-w-[75ch] text-body text-ink-muted">
            A version carries a signature only once a second operator approves it, and the register
            refuses an approver who is the author. Approving is a governance action and is not on
            this screen yet.
          </p>
          {enforcedWithoutApproval(policy) ? (
            <p
              data-testid="unapproved-but-enforced"
              className="mt-3 max-w-[75ch] text-body text-err-fg"
            >
              The endpoint is already enforcing this version&apos;s rules. In this version it
              compiles its policy from the application itself and not from the register, so an
              address can match a row the moment it is proposed. The register has not agreed to this
              version; the endpoint is not waiting for it to. Another operator can agree to it on{" "}
              <Link href="/governance" className="underline underline-offset-2">
                Governance
              </Link>
              .
            </p>
          ) : null}
        </Card>
      )}
    </div>
  );
}

export default workspacePage(PolicyVersionPage);
