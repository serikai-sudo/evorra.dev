import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { RoleChip } from "@mcpshield/ui/components/role-chip";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { ApproveVersion } from "@/components/approve-version";
import { InviteOperator } from "@/components/invite-operator";
import { getBackend, POLICIES_LIMIT, type DeployedPolicy } from "@/lib/backend";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import type { OperatorsRead, OperatorSummary } from "@/lib/operators";
import {
  bareIrHash,
  LIVE_SERVER_ID,
  POLICY_STATUS_LABEL,
  POLICY_STATUS_TONE,
  utcInstant,
  type PolicySummary,
} from "@/lib/policies";
import { hasRole, readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Governance" };

/** Two live tables and one session; nothing here may be built ahead of a request. */
export const dynamic = "force-dynamic";

/**
 * Who may change a policy, and who approved the last change.
 *
 * The screen the four-eyes rule needs to exist. The database has refused an approver equal to the
 * author since step 20a, and until this page there was no second operator anywhere in the product
 * to be that approver: every proposal stayed pending forever.
 *
 * `operator` and above may read it and approve. `admin` may also create an operator, which is the
 * one write in the system that leaves no entry in the audit chain — so the screen says that, in
 * the same place it offers the button.
 */
export default async function GovernancePage(): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !hasRole(session, "operator")) {
    // Not reachable by its URL either. The layout would have redirected a visitor with no
    // session; this is the reviewer who has one.
    notFound();
  }
  const mayInvite = hasRole(session, "admin");

  const [operators, policies] = await Promise.all([
    getBackend().operators(),
    getBackend().policies(deployedPolicy()),
  ]);

  return (
    <>
      <ScreenHeader
        title="Governance"
        subtitle="Who may change a policy, and who approved the last change."
        mono="RBAC · MFA · FOUR-EYES"
      />

      <div className="flex flex-col gap-8 px-10 py-8">
        <div className="grid items-start gap-6 xl:grid-cols-[0.95fr_1.25fr]">
          <Operators
            read={operators.source === "live" ? operators.data : undefined}
            mayInvite={mayInvite}
          />
          <Versions
            policies={policies.source === "live" ? policies.data : undefined}
            viewer={session.sub}
          />
        </div>
        <Trace />
      </div>
    </>
  );
}

function deployedPolicy(): DeployedPolicy | undefined {
  const live = getLiveServerSnapshot();
  const irHash = bareIrHash(live?.irId);
  return irHash === undefined ? undefined : { irHash, serverLabel: LIVE_SERVER_ID };
}

function Unavailable({
  title,
  children,
}: {
  readonly title: string;
  readonly children: string;
}): JSX.Element {
  return (
    <>
      <h3 className="font-display text-[16px] font-semibold text-ink-strong">{title}</h3>
      <p className="mt-2 max-w-[62ch] text-[13.5px] text-ink-muted">{children}</p>
    </>
  );
}

function Operators({
  read,
  mayInvite,
}: {
  readonly read: OperatorsRead | undefined;
  readonly mayInvite: boolean;
}): JSX.Element {
  return (
    <Card className="flex flex-col gap-5">
      <div>
        <MonoLabel>rbac · mfa</MonoLabel>
        <h2 className="mt-2 font-display text-[18px] font-semibold text-ink-strong">
          Operators and roles
        </h2>
      </div>

      {read === undefined ? (
        <Unavailable title="The operator register is unavailable">
          This panel reads `operator_accounts`, and the database is either not configured or did not
          answer. It lists nobody rather than sample people: a made-up name beside a role that may
          change a bank&apos;s policy is the worst kind of demo data.
        </Unavailable>
      ) : (
        <OperatorList read={read} />
      )}

      <div className="border-t border-beige-line-soft pt-4">
        <MonoLabel>admin &gt; operator &gt; reviewer · one identity, one spelling</MonoLabel>
      </div>

      {mayInvite ? (
        <div data-testid="invite-panel" className="border-t border-beige-line-soft pt-5">
          <h3 className="font-display text-[15px] font-semibold text-ink-strong">Add a reader</h3>
          <p className="mt-1.5 mb-3.5 max-w-[56ch] text-[12.5px] leading-snug text-ink-muted">
            The password and the authenticator seed are shown once, here, and stored only in a form
            nobody can read back.
          </p>
          <InviteOperator />
        </div>
      ) : null}
    </Card>
  );
}

function OperatorList({ read }: { readonly read: OperatorsRead }): JSX.Element {
  if (read.operators.length === 0) {
    return (
      <Unavailable title="No operators yet">
        The register answered and holds nobody. Whoever administers the database creates the first
        admin; every account after that can be created from this screen.
      </Unavailable>
    );
  }
  return (
    <>
      <ul className="flex flex-col gap-0.5">
        {read.operators.map((operator) => (
          <OperatorRow key={operator.sub} operator={operator} />
        ))}
      </ul>
      {read.unreadable > 0 ? (
        <p data-testid="unreadable-operators" className="text-[12.5px] text-warn-fg">
          {read.unreadable} row{read.unreadable === 1 ? "" : "s"} name a role this build does not
          know, so they are left out rather than shown with a role nobody granted.
        </p>
      ) : null}
    </>
  );
}

function OperatorRow({ operator }: { readonly operator: OperatorSummary }): JSX.Element {
  return (
    <li
      data-testid="operator-row"
      data-role={operator.role}
      className="flex items-center gap-3 rounded-lg px-1 py-2.5 hover:bg-beige-bg"
    >
      <span
        aria-hidden="true"
        className="flex size-9 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[12px] font-semibold text-accent"
      >
        {operator.initials}
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[13.5px] font-medium text-ink-strong">
          {operator.displayName}
        </span>
        <span className="block truncate font-mono text-[12px] text-ink-dim">{operator.sub}</span>
      </span>
      {operator.active ? null : <StatusPill tone="neutral">inactive</StatusPill>}
      <RoleChip role={operator.role} />
    </li>
  );
}

function Versions({
  policies,
  viewer,
}: {
  readonly policies: readonly PolicySummary[] | undefined;
  readonly viewer: string;
}): JSX.Element {
  return (
    <Card className="flex flex-col gap-5">
      <div>
        <MonoLabel>four eyes</MonoLabel>
        <h2 className="mt-2 font-display text-[18px] font-semibold text-ink-strong">
          Policy versions
        </h2>
      </div>

      {policies === undefined ? (
        <Unavailable title="The policy register is unavailable">
          This panel reads `policy_versions`, and the database is either not configured or did not
          answer.
        </Unavailable>
      ) : policies.length === 0 ? (
        <Unavailable title="No versions yet">
          A version appears here when an operator compiles a rule and proposes it. A second operator
          then signs it off, and the signature covers the instant the register recorded.
        </Unavailable>
      ) : (
        <>
          <ul className="flex flex-col divide-y divide-beige-line-soft">
            {policies.map((policy) => (
              <VersionRow key={policy.versionNumber} policy={policy} viewer={viewer} />
            ))}
          </ul>
          {policies.length < POLICIES_LIMIT ? null : (
            // A pending version older than this window cannot be approved from a list that does
            // not mention it, so the list says it is a window.
            <p data-testid="versions-capped" className="text-[12.5px] text-ink-soft">
              The newest {String(POLICIES_LIMIT)} versions. An older one that is still awaiting
              approval is not on this list.
            </p>
          )}
        </>
      )}

      <div className="border-t border-beige-line-soft pt-4">
        <MonoLabel>
          author ≠ approver enforced in schema · the signature covers the approval instant
        </MonoLabel>
      </div>
    </Card>
  );
}

function VersionRow({
  policy,
  viewer,
}: {
  readonly policy: PolicySummary;
  readonly viewer: string;
}): JSX.Element {
  const pending = policy.status === "pending";
  const own = policy.authorSub === viewer;
  return (
    <li
      data-testid="version-row"
      data-status={policy.status}
      className="flex gap-4 py-4 first:pt-0"
    >
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            href={`/policies/${String(policy.versionNumber)}`}
            className="text-[13.5px] font-medium text-ink-strong hover:text-accent"
          >
            {policy.name}
          </Link>
          <span className="font-mono text-[12px] text-ink-dim">#{policy.versionNumber}</span>
          <StatusPill tone={POLICY_STATUS_TONE[policy.status]}>
            {POLICY_STATUS_LABEL[policy.status]}
          </StatusPill>
        </div>
        <MonoLabel className="mt-1.5 normal-case">
          ir-{policy.irHashPrefix} · by {policy.authorSub}
        </MonoLabel>
        <MonoLabel className="mt-1 normal-case">
          {policy.approverSub === undefined
            ? "approved by nobody yet"
            : `approved by ${policy.approverSub} · ${utcInstant(policy.approvedAt)}`}
        </MonoLabel>
      </div>
      <div className="shrink-0">
        {!pending ? null : own ? (
          // Said out loud rather than left as a missing button. The rule is the subject of this
          // screen, and an operator should learn it here and not by pressing and being refused.
          <p
            data-testid="own-proposal"
            className="max-w-[22ch] text-right text-[12.5px] leading-snug text-ink-soft"
          >
            You proposed this one. Another operator approves it.
          </p>
        ) : (
          <ApproveVersion versionNumber={policy.versionNumber} />
        )}
      </div>
    </li>
  );
}

function Trace(): JSX.Element {
  return (
    <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
      <div className="rounded-xl border border-ok-fg/20 bg-ok-bg px-5 py-4">
        <h2 className="font-display text-[15px] font-semibold text-ok-fg">
          One chain, in the order things happened
        </h2>
        <p className="mt-1.5 max-w-[72ch] text-[13px] leading-relaxed text-ok-fg/90">
          An operator&apos;s login and a policy approval are appended to the same hash chain as an
          agent&apos;s tool call, under the same lock, so one verification covers all of it. The
          entries are hash-linked; what signs them is a checkpoint, when the writer that produces
          them is running.
        </p>
        <Link
          href="/activity"
          className="mt-3 inline-block text-[13px] font-semibold text-ok-fg underline underline-offset-2"
        >
          Open the audit chain →
        </Link>
      </div>
      <div
        data-testid="creation-gap"
        className="rounded-xl border border-warn-fg/25 bg-warn-bg px-5 py-4"
      >
        <h2 className="font-display text-[15px] font-semibold text-warn-fg">
          Two things are not in it
        </h2>
        <p className="mt-1.5 text-[13px] leading-relaxed text-warn-fg/90">
          Creating an account, which the chain has no event type for, so this screen creates readers
          only. And an approval whose entry the chain refused: the register keeps it, the press says
          so, and nobody can approve that version again. Both are reported rather than assumed away.
        </p>
      </div>
    </div>
  );
}
