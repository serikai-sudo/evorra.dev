import { workspacePage } from "@/lib/workspace-request";
import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { RoleChip } from "@mcpshield/ui/components/role-chip";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import Link from "next/link";
import { forbidden } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { ApproveVersion } from "@/components/approve-version";
import { Unavailable } from "@/components/unavailable";
import { getBackend, POLICIES_LIMIT, type DeployedPolicy, type Sourced } from "@/lib/backend";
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
 * `operator` and above may read it and approve. Who may sign in at all, and the two writes that
 * change that, belong to `/team`, which is admin-only as a whole: that is why this screen has no
 * in-page role branch left in it.
 */
async function GovernancePage(): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !hasRole(session, "operator")) {
    // Not reachable by its URL either. The layout would have redirected a visitor with no
    // session; this is the reviewer who has one, and they get a 403 that says what their role can
    // do rather than a 404 that pretends the screen is not there.
    forbidden();
  }
  const mayManageTeam = hasRole(session, "admin");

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

      <div className="flex flex-col gap-8 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <div className="grid items-start gap-6 xl:grid-cols-[0.95fr_1.25fr]">
          <Operators read={operators} mayManageTeam={mayManageTeam} />
          <Versions policies={policies} viewer={session.sub} />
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

/** A register that answered and holds nothing: not unavailable, and said in its own words. */
function Empty({
  title,
  children,
}: {
  readonly title: string;
  readonly children: string;
}): JSX.Element {
  return (
    <>
      <h3 className="font-display text-h3 font-semibold text-ink-strong">{title}</h3>
      <p className="mt-2 max-w-[62ch] text-body text-ink-muted">{children}</p>
    </>
  );
}

function Operators({
  read,
  mayManageTeam,
}: {
  readonly read: Sourced<OperatorsRead>;
  readonly mayManageTeam: boolean;
}): JSX.Element {
  return (
    <Card className="flex flex-col gap-5">
      <div>
        <MonoLabel>rbac · mfa</MonoLabel>
        <h2 className="mt-2 font-display text-h3 font-semibold text-ink-strong">
          Operators and roles
        </h2>
      </div>

      {read.source !== "live" ? (
        <Unavailable
          title="The operator register is unavailable"
          reason={read.source === "unavailable" ? read.reason : "not_configured"}
          level={3}
          card={false}
        >
          It lists nobody rather than sample people: a made-up name beside a role that may change a
          bank&apos;s policy is the worst kind of demo data.
        </Unavailable>
      ) : (
        <OperatorList read={read.data} />
      )}

      <div className="border-t border-line-soft pt-4">
        <MonoLabel>admin &gt; operator &gt; reviewer · one identity, one spelling</MonoLabel>
      </div>

      {/*
        A link only for somebody who may use it. An operator sent to `/team` would meet a 403,
        which is worse than not being offered the screen at all.
      */}
      {mayManageTeam ? (
        <Link
          href="/team"
          data-testid="team-link"
          className={cn(
            "rounded text-sm font-semibold text-accent hover:text-accent-strong",
            focusRing,
          )}
        >
          Invite somebody, or take access away →
        </Link>
      ) : null}
    </Card>
  );
}

function OperatorList({ read }: { readonly read: OperatorsRead }): JSX.Element {
  if (read.operators.length === 0) {
    return (
      <Empty title="No operators yet">
        The register answered and holds nobody. Whoever administers the database creates the first
        admin; every account after that can be created from this screen.
      </Empty>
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
        <p data-testid="unreadable-operators" className="text-sm text-warn-fg">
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
      className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg px-1 py-2.5 hover:bg-surface-2"
    >
      <span
        aria-hidden="true"
        className="flex size-9 shrink-0 items-center justify-center rounded-full bg-accent-soft text-sm font-semibold text-accent-strong"
      >
        {operator.initials}
      </span>
      <span className="min-w-0 flex-1 basis-40">
        <span className="block truncate text-body font-medium text-ink-strong">
          {operator.displayName}
        </span>
        <span className="block truncate font-mono text-sm text-ink-dim">{operator.sub}</span>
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
  readonly policies: Sourced<readonly PolicySummary[]>;
  readonly viewer: string;
}): JSX.Element {
  return (
    <Card className="flex flex-col gap-5">
      <div>
        <MonoLabel>four eyes</MonoLabel>
        <h2 className="mt-2 font-display text-h3 font-semibold text-ink-strong">Policy versions</h2>
      </div>

      {policies.source !== "live" ? (
        <Unavailable
          title="The policy register is unavailable"
          reason={policies.source === "unavailable" ? policies.reason : "not_configured"}
          level={3}
          card={false}
        />
      ) : policies.data.length === 0 ? (
        <Empty title="No versions yet">
          A version appears here when an operator compiles a rule and proposes it. A second operator
          then signs it off, and the signature covers the instant the register recorded.
        </Empty>
      ) : (
        <>
          <ul className="flex flex-col divide-y divide-line-soft">
            {policies.data.map((policy) => (
              <VersionRow key={policy.versionNumber} policy={policy} viewer={viewer} />
            ))}
          </ul>
          {policies.data.length < POLICIES_LIMIT ? null : (
            // A pending version older than this window cannot be approved from a list that does
            // not mention it, so the list says it is a window.
            <p data-testid="versions-capped" className="text-sm text-ink-soft">
              The newest {String(POLICIES_LIMIT)} versions. An older one that is still awaiting
              approval is not on this list.
            </p>
          )}
        </>
      )}

      <div className="border-t border-line-soft pt-4">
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
      className="flex flex-wrap gap-4 py-4 first:pt-0"
    >
      <div className="min-w-0 flex-1 basis-56">
        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            href={`/policies/${String(policy.versionNumber)}`}
            className={cn(
              "rounded text-body font-medium text-ink-strong hover:text-accent",
              focusRing,
            )}
          >
            {policy.name}
          </Link>
          <span className="font-mono text-sm text-ink-dim">#{policy.versionNumber}</span>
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
            className="max-w-[22ch] text-sm text-ink-soft sm:text-right"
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
      <div className="rounded-xl border border-success-line bg-success-bg px-5 py-4">
        <h2 className="font-display text-h3 font-semibold text-success-fg">
          One chain, in the order things happened
        </h2>
        <p className="mt-1.5 max-w-[72ch] text-sm text-success-fg">
          An operator&apos;s login and a policy approval are appended to the same hash chain as an
          agent&apos;s tool call, under the same lock, so one verification covers all of it. The
          entries are hash-linked; what signs them is a checkpoint, when the writer that produces
          them is running.
        </p>
        <Link
          href="/activity"
          className={cn(
            "mt-3 inline-block rounded text-sm font-semibold text-success-fg underline underline-offset-2",
            focusRing,
          )}
        >
          Open the audit chain →
        </Link>
      </div>
      <div
        data-testid="approval-gap"
        className="rounded-xl border border-warn-line bg-warn-bg px-5 py-4"
      >
        <h2 className="font-display text-h3 font-semibold text-warn-fg">One thing is not in it</h2>
        <p className="mt-1.5 text-sm text-warn-fg">
          An approval whose entry the chain refused: the register keeps it, the press says so, and
          nobody can approve that version again. It is reported rather than assumed away. Inviting
          somebody and activating an account are both in the chain, so creating an account is no
          longer the hole it was.
        </p>
      </div>
    </div>
  );
}

export default workspacePage(GovernancePage);
