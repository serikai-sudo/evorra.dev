import { Card } from "@mcpshield/ui/components/card";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { getBackend } from "@/lib/backend";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import {
  bareIrHash,
  LIVE_SERVER_ID,
  parseVersionNumber,
  POLICY_STATUS_LABEL,
  POLICY_STATUS_TONE,
  utcInstant,
  type PolicyDetail,
} from "@/lib/policies";

export const metadata: Metadata = { title: "Policy version" };

/** The register and the state of the live server are read per request, never at build time. */
export const dynamic = "force-dynamic";

function Field({
  label,
  children,
  mono = false,
}: {
  readonly label: string;
  readonly children: ReactNode;
  readonly mono?: boolean;
}): JSX.Element {
  return (
    <div className="border-b border-beige-line-soft py-3 last:border-b-0 sm:grid sm:grid-cols-[220px_minmax(0,1fr)] sm:gap-4">
      <dt className="text-[13px] text-ink-muted">{label}</dt>
      <dd
        className={
          mono
            ? "mt-1 overflow-x-auto font-mono text-[12.5px] break-all text-ink-strong sm:mt-0"
            : "mt-1 text-[13.5px] text-ink-strong sm:mt-0"
        }
      >
        {children}
      </dd>
    </div>
  );
}

export default async function PolicyVersionPage({
  params,
}: {
  readonly params: Promise<{ readonly versionNumber: string }>;
}): Promise<JSX.Element> {
  const versionNumber = parseVersionNumber((await params).versionNumber);
  if (versionNumber === undefined) {
    notFound();
  }

  // Three states, not two. Before anything has called `/api/mcp` the composition has not been
  // built, so this screen does not know that the version is not enforced: it knows only that it
  // has nothing to compare against. Reading that as "on another policy" would be a claim.
  const live = getLiveServerSnapshot();
  const irHash = bareIrHash(live?.irId);
  const loaded = await getBackend().policy(
    versionNumber,
    irHash === undefined ? undefined : { irHash, serverLabel: LIVE_SERVER_ID },
  );

  if (loaded.source === "unavailable") {
    return (
      <>
        <ScreenHeader title={`Version #${String(versionNumber)}`} />
        <div className="px-10 py-8">
          <Card>
            <h2 className="font-display text-[18px] font-semibold text-ink-strong">
              The policy register is unavailable
            </h2>
            <p className="mt-2 max-w-[70ch] text-[14px] text-ink-muted">
              This screen reads one row of `policy_versions`, and the database is either not
              configured or did not answer. It shows nothing rather than a version your bank never
              approved.
            </p>
          </Card>
        </div>
      </>
    );
  }
  // A version that is not in the register is not a version, exactly like an unknown server id.
  if (loaded.data === undefined) {
    notFound();
  }
  return <Detail policy={loaded.data} endpointStarted={live !== undefined} />;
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
    <>
      <ScreenHeader
        title={policy.name}
        subtitle={`Version #${String(policy.versionNumber)} of the signed policy register.`}
        mono={`ir-${policy.irHash}`}
        actions={
          <StatusPill tone={POLICY_STATUS_TONE[policy.status]}>
            {POLICY_STATUS_LABEL[policy.status]}
          </StatusPill>
        }
      />

      <div className="flex flex-col gap-6 px-10 py-8">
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

        <Card className="px-7 py-6">
          <MonoLabel>The rule, as it was written</MonoLabel>
          {/*
           * The register does not constrain this column, so the text is rendered as text and
           * never as markup, and `policies.ts` strips the invisible characters out of the name.
           * Pre-wrap keeps the operator's own line breaks without letting them become layout.
           */}
          <p className="mt-3 max-w-[80ch] text-[15px] leading-[1.6] whitespace-pre-wrap text-ink-strong">
            {policy.requirementText}
          </p>
        </Card>

        <Card className="px-7 py-6">
          <MonoLabel className="mb-2">What a regulator can match</MonoLabel>
          <dl>
            <Field label="Requirement digest" mono>
              {policy.requirementHash}
            </Field>
            <Field label="IR address" mono>
              ir-{policy.irHash}
            </Field>
            <Field label="Cedar bundle digest" mono>
              {policy.bundleDigest}
            </Field>
            <Field label="Proposed by">{policy.authorSub}</Field>
            <Field label="Proposed at">{utcInstant(policy.createdAt)}</Field>
            <Field label="Approved by">{policy.approverSub ?? "— not yet approved"}</Field>
            <Field label="Approved at">{utcInstant(policy.approvedAt)}</Field>
            <Field label="Signing key" mono>
              {policy.signatureKeyId ?? "—"}
            </Field>
          </dl>
          <p className="mt-4 border-t border-beige-line-soft pt-4 text-[13px] leading-[1.55] text-ink-muted">
            The three digests are what a signed policy version covers. The requirement digest is
            computed from the text above, so a regulator holding their own copy of the rule can
            check it matches without this screen handing them the text.
          </p>
        </Card>

        {policy.signed ? null : (
          <Card className="px-7 py-6">
            <h2 className="font-display text-[17px] font-bold text-ink-strong">
              Not approved, so not signed
            </h2>
            <p className="mt-2 max-w-[75ch] text-[13.5px] leading-[1.55] text-ink-muted">
              A version carries a signature only once a second operator approves it, and the
              register refuses an approver who is the author. Approving is a governance action and
              is not on this screen yet.
            </p>
            {enforcedWithoutApproval(policy) ? (
              <p
                data-testid="unapproved-but-enforced"
                className="mt-3 max-w-[75ch] text-[13.5px] leading-[1.55] text-err-fg"
              >
                The endpoint is already enforcing this version&apos;s rules. In this version it
                compiles its policy from the application itself and not from the register, so an
                address can match a row the moment it is proposed. The register has not agreed to
                this version; the endpoint is not waiting for it to. Another operator can agree to
                it on{" "}
                <Link href="/governance" className="underline underline-offset-2">
                  Governance
                </Link>
                .
              </p>
            ) : null}
          </Card>
        )}
      </div>
    </>
  );
}
