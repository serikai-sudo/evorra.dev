import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { RoleChip } from "@mcpshield/ui/components/role-chip";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import Link from "next/link";
import { forbidden } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { DeactivateMember } from "@/components/deactivate-member";
import { InviteMember } from "@/components/invite-member";
import { RevokeInvite } from "@/components/revoke-invite";
import { Unavailable } from "@/components/unavailable";
import { getBackend, type Sourced } from "@/lib/backend";
import { utcInstant } from "@/lib/instant";
import { INVITE_HEADING, INVITE_LEAD } from "@/lib/invite-view";
import type { OperatorsRead } from "@/lib/operators";
import { hasRole, readSession } from "@/lib/session";
import {
  ACTIVITY_BADGE,
  ACTIVITY_EMPTY,
  ACTIVITY_GAP,
  ACTIVITY_HEADING,
  ACCOUNT_EVENT_LABEL,
  ACCOUNT_EVENT_TONE,
  INVITES_EMPTY,
  INVITES_EXPIRED_NOTE,
  INVITES_HEADING,
  INVITES_LEAD,
  INVITES_NO_LINK,
  MEMBERS_EMPTY,
  MEMBERS_HEADING,
  MEMBERS_NOTE,
  MEMBER_BLOCK_TEXT,
  PROMOTION_HEADING,
  PROMOTION_LEAD,
  PROMOTION_PENDING,
  PROVIDER_LABEL,
  TEAM_SUBTITLE,
  teamMembers,
  type AccountActivityRead,
  type AccountEventView,
  type InvitesRead,
  type InviteView,
  type MemberView,
} from "@/lib/team-view";

export const metadata: Metadata = { title: "Team" };

/** Three live reads and one session; nothing here may be built ahead of a request. */
export const dynamic = "force-dynamic";

/**
 * Who can sign in to this deployment, and the two ways that changes.
 *
 * Admin-only as a whole, which is why there is no in-page role branch anywhere on it: every
 * control here changes who has access, so a weaker role gets the screen's 403 rather than a page
 * with most of its buttons missing.
 *
 * There is deliberately **no `loading.tsx` on this segment and no Suspense on it**: a fallback
 * streams a 200 into the response before the page has decided whether this role may see the screen
 * at all, and the 403 the reviewer suite pins would arrive as a 200 with a spinner in it.
 */
export default async function TeamPage({
  searchParams,
}: {
  readonly searchParams: Promise<{ readonly before?: string }>;
}): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  if (session === undefined || !hasRole(session, "admin")) {
    // Before a single loader is awaited: below the gate nothing learns whether the register is
    // reachable, and a refused request costs no reads.
    forbidden();
  }
  const before = beforeOf((await searchParams).before);
  const backend = getBackend();
  const [members, invites, activity] = await Promise.all([
    backend.operators(),
    backend.pendingInvites(),
    backend.accountEvents(before),
  ]);

  return (
    <>
      <ScreenHeader
        title="Team"
        subtitle={TEAM_SUBTITLE}
        mono="RBAC · ONE-TIME LINKS · AUDITED"
        breadcrumbs={[{ label: "Governance", href: "/governance" }, { label: "Team" }]}
        actions={
          <a
            href="#invite"
            data-testid="invite-anchor"
            className={buttonClassName({ variant: "primary", size: "md" })}
          >
            Invite member
          </a>
        }
      />

      <div className="flex flex-col gap-8 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <Members read={members} viewer={session.sub} />

        <div className="grid items-start gap-6 xl:grid-cols-2">
          <Invitations read={invites} />
          <Promotion />
        </div>

        {/* The anchor the header's button moves focus to; `tabIndex` so focus actually lands. */}
        {/*
         * `invite-panel` is the name the invitation form has had since 2B, and it is kept on the
         * element that moved rather than renamed: `reviewer.spec.ts` asserts its absence for a
         * weaker role, and the hosted-db cycle drives it. The anchor target and the panel are the
         * same element, so there is one thing to find and one thing to focus.
         */}
        <section id="invite" tabIndex={-1} data-testid="invite-panel" className="outline-none">
          <Card className="flex flex-col gap-4">
            <div>
              <MonoLabel>team</MonoLabel>
              <h2 className="mt-2 font-display text-h3 font-semibold text-ink-strong">
                {INVITE_HEADING}
              </h2>
              <p className="mt-1.5 max-w-[62ch] text-sm text-ink-muted">{INVITE_LEAD}</p>
            </div>
            <InviteMember />
          </Card>
        </section>

        <Activity read={activity} before={before} />
      </div>
    </>
  );
}

/** A `before` out of the query string, or nothing: a value that is not a sequence number is none. */
function beforeOf(value: string | undefined): number | undefined {
  if (value === undefined || !/^[1-9][0-9]{0,15}$/.test(value)) {
    return undefined;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

function Members({
  read,
  viewer,
}: {
  readonly read: Sourced<OperatorsRead>;
  readonly viewer: string;
}): JSX.Element {
  if (read.source !== "live") {
    return (
      <Unavailable
        title="The operator register is unavailable"
        reason={read.source === "unavailable" ? read.reason : "not_configured"}
      >
        It lists nobody rather than sample people: a made-up name beside a role that may change a
        bank&apos;s policy is the worst kind of demo data.
      </Unavailable>
    );
  }
  const shaped = teamMembers(read.data, viewer);
  if (shaped.members.length === 0) {
    return (
      <Card>
        <h2 className="font-display text-h3 font-semibold text-ink-strong">No members yet</h2>
        <p className="mt-2 max-w-[70ch] text-body text-ink-muted">{MEMBERS_EMPTY}</p>
      </Card>
    );
  }
  return (
    <Card className="overflow-hidden" padded={false}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-2 px-5 py-3.5">
        <h2 className="font-display text-h3 font-semibold text-ink-strong">
          {MEMBERS_HEADING}{" "}
          <span className="font-mono text-sm font-normal text-ink-soft">
            · {String(shaped.members.length)}
          </span>
        </h2>
        <span className="text-sm text-ink-soft">{MEMBERS_NOTE}</span>
      </div>
      <TableScroll label="Members">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Members of this deployment, by address</caption>
          <thead>
            <tr className="border-b border-line text-label text-ink-soft uppercase">
              <th scope="col" className="px-5 py-3 font-medium">
                Email
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Role
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Signs in with
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Status
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Added
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            {shaped.members.map((member) => (
              <MemberRow key={member.sub} member={member} />
            ))}
          </tbody>
        </table>
      </TableScroll>
      {shaped.unreadable > 0 ? (
        <p
          data-testid="unreadable-members"
          className="border-t border-line px-5 py-3 text-sm text-warn-fg"
        >
          {shaped.unreadable} row{shaped.unreadable === 1 ? "" : "s"} name a role this build does
          not know, so they are left out rather than shown with a role nobody granted.
        </p>
      ) : null}
    </Card>
  );
}

function MemberRow({ member }: { readonly member: MemberView }): JSX.Element {
  return (
    <tr
      data-testid="member-row"
      data-role={member.role}
      data-active={member.active}
      className="border-b border-line-soft last:border-b-0 hover:bg-surface-2"
    >
      <td className="px-5 py-3.5">
        <span className="block font-medium text-ink-strong">{member.displayName}</span>
        <span className="block font-mono text-sm break-all text-ink-dim">{member.sub}</span>
      </td>
      <td className="px-5 py-3.5">
        <RoleChip role={member.role} />
      </td>
      <td className="px-5 py-3.5 text-sm text-ink-muted">{PROVIDER_LABEL[member.provider]}</td>
      <td className="px-5 py-3.5">
        {member.active ? (
          <StatusPill tone="ok">active</StatusPill>
        ) : (
          <StatusPill tone="neutral">deactivated</StatusPill>
        )}
      </td>
      <td className="px-5 py-3.5 font-mono text-sm whitespace-nowrap text-ink-muted">
        {utcInstant(member.createdAt)}
      </td>
      <td className="px-5 py-3.5">
        {member.mayDeactivate ? (
          <DeactivateMember sub={member.sub} />
        ) : (
          // Said rather than left as a missing button: the reason is the subject of this screen,
          // and an admin should learn it here and not by pressing and being refused.
          <span data-testid="member-blocked" className="text-sm text-ink-soft">
            {member.blockedReason === undefined ? "—" : MEMBER_BLOCK_TEXT[member.blockedReason]}
          </span>
        )}
      </td>
    </tr>
  );
}

function Invitations({ read }: { readonly read: Sourced<InvitesRead> }): JSX.Element {
  return (
    <Card className="flex flex-col gap-4">
      <div>
        <MonoLabel>one-time links</MonoLabel>
        <h2 className="mt-2 font-display text-h3 font-semibold text-ink-strong">
          {INVITES_HEADING}
        </h2>
        <p className="mt-1.5 max-w-[62ch] text-sm text-ink-muted">{INVITES_LEAD}</p>
      </div>

      {read.source !== "live" ? (
        <Unavailable
          title="The invitation list is unavailable"
          reason={read.source === "unavailable" ? read.reason : "not_configured"}
          level={3}
          card={false}
        />
      ) : read.data.invites.length === 0 ? (
        <p className="text-body text-ink-muted">{INVITES_EMPTY}</p>
      ) : (
        <>
          <ul className="flex flex-col divide-y divide-line-soft">
            {read.data.invites.map((invite) => (
              <InviteRow key={invite.id} invite={invite} />
            ))}
          </ul>
          {read.data.invites.some((invite) => invite.expired) ? (
            <p data-testid="invites-expired-note" className="text-sm text-warn-fg">
              {INVITES_EXPIRED_NOTE}
            </p>
          ) : null}
        </>
      )}

      <p className="border-t border-line-soft pt-3.5 text-sm text-ink-soft">{INVITES_NO_LINK}</p>
    </Card>
  );
}

function InviteRow({ invite }: { readonly invite: InviteView }): JSX.Element {
  return (
    <li
      data-testid="open-invite-row"
      data-expired={invite.expired}
      className="flex flex-wrap items-start justify-between gap-3 py-3.5 first:pt-0"
    >
      <div className="min-w-0 flex-1 basis-48">
        <span className="block font-mono text-sm break-all text-ink-strong">{invite.sub}</span>
        <span className="mt-1.5 flex flex-wrap items-center gap-2">
          <RoleChip role={invite.role} />
          {invite.expired ? (
            <StatusPill tone="warn">expired</StatusPill>
          ) : (
            <span className="text-sm text-ink-muted">{invite.window}</span>
          )}
        </span>
        <MonoLabel className="mt-1.5 normal-case">
          invited by {invite.invitedBy} · expires {utcInstant(invite.expiresAt)}
        </MonoLabel>
      </div>
      <RevokeInvite inviteId={invite.id} />
    </li>
  );
}

/**
 * The four-eyes promotion the register is built for, and the fact that it does not exist yet.
 *
 * No link and no control: a link to a route that is not there is a 404, and a disabled control
 * would still say a screen exists. `PlannedView` is not reused — it is a whole-page block for a
 * version-hub tab — but its rule is: the honest content of something unbuilt is its contract.
 */
function Promotion(): JSX.Element {
  return (
    <Card className="bg-surface-2">
      <div data-testid="promotion-planned" className="flex flex-col gap-3">
        <div>
          <MonoLabel>four eyes</MonoLabel>
          <h2 className="mt-2 font-display text-h3 font-semibold text-ink-strong">
            {PROMOTION_HEADING}
          </h2>
        </div>
        <p className="max-w-[62ch] text-sm text-ink-muted">{PROMOTION_LEAD}</p>
        <p className="max-w-[62ch] text-sm font-medium text-warn-fg">{PROMOTION_PENDING}</p>
      </div>
    </Card>
  );
}

function Activity({
  read,
  before,
}: {
  readonly read: Sourced<AccountActivityRead>;
  readonly before: number | undefined;
}): JSX.Element {
  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="font-display text-h3 font-semibold text-ink-strong">{ACTIVITY_HEADING}</h2>
        <StatusPill tone="info" dot={false}>
          {ACTIVITY_BADGE}
        </StatusPill>
        <Link
          href="/activity"
          className={cn(
            "rounded text-sm font-semibold text-accent hover:text-accent-strong",
            focusRing,
          )}
        >
          Open the whole chain →
        </Link>
      </div>

      {read.source !== "live" ? (
        <Unavailable
          title="The audit chain is unavailable"
          reason={read.source === "unavailable" ? read.reason : "not_configured"}
        >
          It shows nothing rather than sample entries.
        </Unavailable>
      ) : read.data.events.length === 0 ? (
        <Card>
          <h3 className="font-display text-h3 font-semibold text-ink-strong">
            {before === undefined ? "Nothing yet" : "No older entries"}
          </h3>
          <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
            {before === undefined ? ACTIVITY_EMPTY : "This is the start of the chain."}
          </p>
        </Card>
      ) : (
        <Card className="overflow-hidden" padded={false}>
          <TableScroll label="Account activity">
            <table className="w-full border-collapse text-left">
              <caption className="sr-only">
                Account entries of the audit chain, newest first
              </caption>
              <thead>
                <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                  <th scope="col" className="px-5 py-3 font-medium">
                    Seq
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Entry
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Whose account
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    By
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Recorded
                  </th>
                </tr>
              </thead>
              <tbody>
                {read.data.events.map((event) => (
                  <AccountEventRowView key={event.sequenceNumber} event={event} />
                ))}
              </tbody>
            </table>
          </TableScroll>
          {read.data.nextBefore === undefined ? null : (
            <div className="border-t border-line px-5 py-3">
              <a
                href={`/team?before=${String(read.data.nextBefore)}`}
                className={cn(
                  "inline-flex min-h-8 items-center rounded text-sm font-medium text-accent hover:text-accent-strong",
                  focusRing,
                )}
              >
                Older entries →
              </a>
            </div>
          )}
          {read.data.unreadable > 0 ? (
            <p
              data-testid="unreadable-events"
              className="border-t border-line px-5 py-3 text-sm text-warn-fg"
            >
              {read.data.unreadable} entr{read.data.unreadable === 1 ? "y" : "ies"} on this page
              could not be read and are left out rather than shown with blanks.
            </p>
          ) : null}
        </Card>
      )}

      <p className="max-w-[80ch] text-sm text-ink-soft">{ACTIVITY_GAP}</p>
    </div>
  );
}

function AccountEventRowView({ event }: { readonly event: AccountEventView }): JSX.Element {
  return (
    <tr
      data-testid="account-event-row"
      data-kind={event.kind}
      className="border-b border-line-soft last:border-b-0 hover:bg-surface-2"
    >
      <td className="px-5 py-3 font-mono text-sm text-ink-muted">{event.sequenceNumber}</td>
      <td className="px-5 py-3">
        <StatusPill tone={ACCOUNT_EVENT_TONE[event.kind]}>
          {ACCOUNT_EVENT_LABEL[event.kind]}
        </StatusPill>
      </td>
      <td className="px-5 py-3">
        <span className="block font-mono text-sm break-all text-ink">{event.subject}</span>
        {event.detail === "" ? null : (
          <span className="block font-mono text-sm text-ink-muted">{event.detail}</span>
        )}
      </td>
      <td className="px-5 py-3 font-mono text-sm break-all text-ink">{event.actor}</td>
      <td className="px-5 py-3 font-mono text-sm whitespace-nowrap text-ink-muted">
        {utcInstant(event.at)}
      </td>
    </tr>
  );
}
