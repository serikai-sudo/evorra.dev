import { verifyPassport, type VerifyReport } from "@mcpshield/evidence";
import { Card } from "@mcpshield/ui/components/card";
import { DomainTile } from "@mcpshield/ui/components/domain-tile";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill, type StatusTone } from "@mcpshield/ui/components/status-pill";
import { VerifySlab } from "@mcpshield/ui/components/verify-slab";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { PassportBuild } from "@/components/passport-build";
import { hasRole, readSession } from "@/lib/session";
import { getLivePassportSnapshot, type PassportState } from "@/lib/live-passport";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import {
  attestationRows,
  claimRows,
  coverageView,
  failureRows,
  invariantRows,
  nestedRows,
  verifyLines,
  type ClaimRow,
  type CoverageView,
  type DomainRow,
  type FailureRow,
  type InvariantRow,
  type NestedRow,
} from "@/lib/passport-view";
import { LIVE_SERVER_ID, utcInstant } from "@/lib/policies";

export const metadata: Metadata = { title: "Report for your regulator" };

/** The passport this process holds is read per request; nothing is prerendered. */
export const dynamic = "force-dynamic";

/**
 * The regulator's report: one signed document, and a verification of it that ran for this request.
 *
 * The screen reads what the process has built and never builds one itself. A build runs the real
 * twenty-attack corpus and a second Cedar engine, so a page that produced a passport on view would
 * run that corpus on every refresh; an operator asks for the document with the button instead.
 * Verifying one, by contrast, needs no Cedar and no database and costs tens of milliseconds, so it
 * happens here, every time, and the slab shows a check that actually ran.
 */
export default async function EvidencePage({
  params,
}: {
  readonly params: Promise<{ readonly id: string }>;
}): Promise<JSX.Element> {
  // One deployment, one report. A registry of servers arrives with deploy.
  if ((await params).id !== LIVE_SERVER_ID) {
    notFound();
  }

  // Reading a report is reviewer work; producing one spends seconds of CPU on real attacks, so the
  // button is not in a reviewer's HTML at all. The action checks the role again on the server.
  const session = await readSession();
  const mayBuild = session.kind === "signed_in" && hasRole(session.session, "operator");

  const state = getLivePassportSnapshot();
  // A verification needs this deployment's public key, which only the running composition holds.
  // With no composition there is nothing to verify against, and saying "the signature does not
  // match" would name the wrong cause: the key is missing, not wrong.
  const keys = verifierOf();
  const verification =
    state.kind === "built" && keys !== undefined ? verifyPassport(state.passport, keys) : undefined;

  return (
    <>
      <ScreenHeader
        title="Report for your regulator"
        subtitle={headerSubtitle(state, verification)}
        {...(state.kind === "built" ? { mono: state.passport.irId } : {})}
        actions={
          <>
            <StatusPill tone={stateTone(state, verification)}>
              {stateLabel(state, verification)}
            </StatusPill>
            {mayBuild ? <PassportBuild /> : null}
          </>
        }
      />

      <div className="grid gap-6 px-10 py-8 xl:grid-cols-[minmax(0,1fr)_340px]">
        {state.kind === "built" && verification !== undefined ? (
          <>
            <div className="flex min-w-0 flex-col gap-6">
              {state.staleAttempt === undefined ? null : (
                <p data-testid="stale-attempt" className="text-[13px] text-warn-fg">
                  A later attempt to produce a report refused at{" "}
                  <span className="font-mono text-[12.5px]">{state.staleAttempt.code}</span>. The
                  document below is the one that was signed, and it is unchanged.
                </p>
              )}
              <Verdict
                lines={verifyLines(state.passport, verification)}
                report={verification}
                failures={failureRows(verification)}
              />
              <Claims rows={claimRows(state.passport, verification)} />
              <Coverage view={coverageView(state.passport.coverage)} />
              <Invariants rows={invariantRows(state.passport.coverage)} />
            </div>
            <aside className="flex flex-col gap-6">
              <TheFile state={state} />
              <Nested
                rows={nestedRows(state.passport)}
                attestations={attestationRows(state.passport)}
              />
              <KeySeparately />
            </aside>
          </>
        ) : (
          <div className="xl:col-span-2">
            <NoReport state={state} verifiable={verifierOf() !== undefined} />
          </div>
        )}
      </div>
    </>
  );
}

/**
 * The verifier of this deployment, or nothing.
 *
 * The passport was signed by this deployment's key, so the only honest verification is one against
 * that key, and only the running composition holds the handle. A built passport implies a
 * composition in this process, so this is undefined only in a process that lost one — and then the
 * screen says it cannot verify rather than reporting a signature that does not match, which would
 * blame the document for a key that is absent.
 */
function verifierOf():
  { readonly verifier: Parameters<typeof verifyPassport>[1]["verifier"] } | undefined {
  const live = getLiveServerSnapshot();
  return live === undefined ? undefined : { verifier: live.evidence.verifier };
}

/**
 * The header says what the verification of this request found, not merely that a file exists.
 *
 * A document that did not verify must not be headed "signed … and verified just now" with a
 * REJECTED slab underneath it. The state says there is a file; only the verification says whether
 * it holds, and the header is the first thing read.
 */
function headerSubtitle(state: PassportState, report: VerifyReport | undefined): string {
  switch (state.kind) {
    case "built":
      return report?.valid === true
        ? `Signed ${utcInstant(state.passport.producedAt)}, and verified again just now.`
        : `Signed ${utcInstant(state.passport.producedAt)}, and this verification refused it.`;
    case "building":
      return "A report is being produced: the policy is lowered, attacked and signed.";
    case "failed":
      return "The last attempt to produce a report refused.";
    case "none":
      return "One signed file that proves, on its own, what your rule was and what it did.";
  }
}

const STATE_TONE: Readonly<Record<PassportState["kind"], StatusTone>> = {
  built: "ok",
  building: "neutral",
  failed: "err",
  none: "neutral",
};

const STATE_LABEL: Readonly<Record<PassportState["kind"], string>> = {
  built: "signed",
  building: "producing",
  failed: "refused",
  none: "none built",
};

function stateTone(state: PassportState, report: VerifyReport | undefined): StatusTone {
  if (state.kind === "built" && report?.valid !== true) {
    return "err";
  }
  return STATE_TONE[state.kind];
}

function stateLabel(state: PassportState, report: VerifyReport | undefined): string {
  if (state.kind === "built" && report?.valid !== true) {
    return "refused by this check";
  }
  return STATE_LABEL[state.kind];
}

function Section({
  title,
  note,
  children,
}: {
  readonly title: string;
  readonly note?: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <section>
      <h2 className="font-display text-[20px] leading-[1.2] font-bold text-ink-strong">{title}</h2>
      {note === undefined ? null : (
        <p className="mt-1.5 max-w-[80ch] text-[13px] leading-[1.55] text-ink-muted">{note}</p>
      )}
      <div className="mt-3.5">{children}</div>
    </section>
  );
}

/** Nothing to describe, and the reason it is nothing. */
function NoReport({
  state,
  verifiable,
}: {
  readonly state: PassportState;
  readonly verifiable: boolean;
}): JSX.Element {
  return (
    <Card className="px-7 py-6">
      <h2 className="font-display text-[18px] font-semibold text-ink-strong">
        {state.kind === "built"
          ? "The report cannot be checked here"
          : state.kind === "failed"
            ? "The report could not be produced"
            : "No report has been built"}
      </h2>
      <p className="mt-2 max-w-[80ch] text-[14px] leading-[1.6] text-ink-muted">
        {state.kind === "built" && !verifiable ? (
          "A report exists, and this process no longer holds the key it was signed with, so it cannot be verified here. It is shown only once it can be checked: a document presented without a verification would be asking to be taken on trust, which is the one thing this screen is for not doing."
        ) : state.kind === "failed" ? (
          <>
            The last attempt refused at <span className="font-mono text-[13px]">{state.code}</span>.
            The code names the step that refused and nothing else: not the variable at fault, not
            the policy, not the keys.
          </>
        ) : state.kind === "building" ? (
          "A report is being produced. It compiles the rule, lowers it to four layers, runs twenty attacks against the result, reads the latest signed checkpoint and signs the lot, so it takes a few seconds."
        ) : (
          "A report is produced on request, because producing one runs the real attack corpus against the running server. Nothing here is a sample: until an operator builds one, there is no document and this screen shows none."
        )}
      </p>
    </Card>
  );
}

/** The verification that ran for this request. */
function Verdict({
  lines,
  report,
  failures,
}: {
  readonly lines: readonly ReturnType<typeof verifyLines>[number][];
  readonly report: VerifyReport;
  readonly failures: readonly FailureRow[];
}): JSX.Element {
  return (
    <Section
      title="What a regulator will find"
      note="Every line below came from a verifier that ran against this document a moment ago. It re-derives the four layers from the policy, re-runs the cross-layer check and recomputes the coverage, then compares: a recorded layer is never taken on trust."
    >
      <VerifySlab lines={lines} verdict={report.valid ? "VALID" : "REJECTED"} />
      {failures.length === 0 ? null : (
        <Card className="mt-4 px-6 py-5" data-testid="verify-failures">
          <MonoLabel>What did not check out</MonoLabel>
          <ul className="mt-3 flex flex-col gap-2.5">
            {failures.map((failure, index) => (
              // The verifier deduplicates its failures, so the pair is unique; the index keeps
              // the key stable even if that ever changes.
              <li key={`${String(index)}:${failure.code}`}>
                <div className="font-mono text-[12.5px] text-err-fg">
                  {failure.code} · {failure.detail}
                </div>
                <div className="mt-0.5 text-[13px] text-ink-muted">{failure.text}</div>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </Section>
  );
}

/** The four claims, each tied to the field of the document that carries it. */
function Claims({ rows }: { readonly rows: readonly ClaimRow[] }): JSX.Element {
  return (
    <Section
      title="What this proves"
      note="Each line is a claim the document either carries or does not. One it does not carry is left here saying so: a guarantee that is missing is worth as much to a reader as one that holds."
    >
      <Card className="px-7 py-6">
        <ul className="flex flex-col gap-4">
          {rows.map((row) => (
            <li
              key={row.label}
              data-testid="claim"
              data-carried={row.carried}
              className="flex gap-3.5"
            >
              <StatusPill tone={row.carried ? "ok" : "warn"} className="mt-0.5 shrink-0">
                {row.carried ? "carried" : "not carried"}
              </StatusPill>
              <div className="min-w-0 flex-1">
                <div className="text-[14px] font-medium text-ink-strong">{row.label}</div>
                <div className="mt-0.5 text-[13px] text-ink-muted">{row.detail}</div>
              </div>
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  );
}

function DomainGroup({
  priority,
  rows,
}: {
  readonly priority: string;
  readonly rows: readonly DomainRow[];
}): JSX.Element {
  return (
    <div>
      <MonoLabel className="mb-2">
        Priority {priority} · {rows.length}
      </MonoLabel>
      <div className="grid gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
        {rows.map((row) => (
          <div
            key={row.id}
            data-testid="domain"
            data-status={row.status}
            data-derived={row.derived}
          >
            <DomainTile id={row.id} label={row.title} tone={row.tone} />
            <div className="mt-1 font-mono text-[10.5px] text-ink-dim">
              {row.backedBy.join(", ")}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/** The 25 domains, with the one sentence that keeps a clear gate from reading as a clean bill. */
function Coverage({ view }: { readonly view: CoverageView }): JSX.Element {
  return (
    <Section
      title="Coverage of the 25 domains"
      note={`Four of these are derived, and the verifier re-derives them for itself. ${String(view.byStatus.enforced)} rest on an attestation the producer recorded, and of those only the tool manifest and the audit checkpoint can have a document in this file behind them: identity and resource resilience are the producer's word by design. The remaining ${String(view.byStatus.not_enforced)} are enforced by nothing yet, and say so.`}
    >
      {view.registryMatches ? null : (
        <p data-testid="registry-mismatch" className="mb-3 text-[13px] text-err-fg">
          This report describes a different model of the 25 domains than this build knows, so the
          domains are shown by their own identifiers rather than labelled with words that may not be
          theirs.
        </p>
      )}
      <div className="grid gap-4 sm:grid-cols-4">
        <MetricTile
          label="Proven"
          value={String(view.byStatus.proven)}
          tone="ok"
          hint="derived and re-derived"
        />
        <MetricTile
          label="Enforced"
          value={String(view.byStatus.enforced)}
          tone="accent"
          hint="mechanism attested"
        />
        <MetricTile
          label="Enforced by nothing"
          value={String(view.byStatus.not_enforced)}
          hint="no mechanism yet"
        />
        <MetricTile
          label="Deploy gate"
          value={view.gate}
          tone={view.gate === "clear" ? "ok" : "err"}
          hint={`${String(view.uncoveredA)} priority-A uncovered`}
        />
      </div>
      {/*
       * The gate is clear whenever nothing checkable is broken, and in this deployment most of the
       * model is enforced by nothing at all. Printing the verdict without that is the single most
       * misleading thing this screen could do.
       */}
      <p data-testid="gate-note" className="mt-3 max-w-[80ch] text-[13px] text-warn-fg">
        {view.gate === "clear"
          ? `The gate is clear, which means nothing that can be checked is broken. It does not mean the deployment is covered: ${String(view.uncoveredA)} of the fourteen priority-A domains are enforced by nothing, and the gate judges only the derived layers, the two proof invariants and a profile's mandatory requirements.`
          : "The gate is blocked. Each reason below is either a layer that deviates from the policy, a mandatory requirement unmet, or an invariant the prover refuted or could not decide."}
      </p>
      {view.blockers.length === 0 ? null : (
        <ul
          data-testid="blockers"
          className="mt-2 flex flex-col gap-1 font-mono text-[12px] text-err-fg"
        >
          {view.blockers.map((blocker) => (
            <li key={blocker}>{blocker}</li>
          ))}
        </ul>
      )}
      <div className="mt-5 flex flex-col gap-5">
        {view.byPriority.map((group) => (
          <DomainGroup key={group.priority} priority={group.priority} rows={group.rows} />
        ))}
      </div>
    </Section>
  );
}

/** The nine invariants, each with the reason that says what its status is worth. */
function Invariants({ rows }: { readonly rows: readonly InvariantRow[] }): JSX.Element {
  return (
    <Section
      title="The statements that cut across domains"
      note="A status here is never shown alone. Only `proven` and `refuted` come from the prover exhausting the space; `enforced` is reported for a mechanism this package does not itself verify, and reads the same whether or not anything attested it. The reason is what tells them apart."
    >
      <Card className="overflow-hidden" padded={false}>
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Cross-domain invariants</caption>
          <thead>
            <tr className="border-b border-beige-line bg-beige-bg text-[11.5px] tracking-[0.04em] text-ink-soft uppercase">
              <th scope="col" className="px-5 py-3 font-medium">
                Statement
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Status
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                On what grounds
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Domains
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                data-testid="invariant"
                data-status={row.status}
                className="border-b border-beige-line-soft align-top last:border-b-0"
              >
                <td className="px-5 py-4 font-mono text-[12.5px] text-ink-strong">{row.id}</td>
                <td className="px-5 py-4">
                  <StatusPill
                    tone={
                      row.status === "proven"
                        ? "ok"
                        : row.status === "refuted"
                          ? "err"
                          : row.status === "unknown"
                            ? "neutral"
                            : "accent"
                    }
                  >
                    {row.status}
                  </StatusPill>
                </td>
                <td className="px-5 py-4">
                  <div className="text-[13px] text-ink-strong">{row.reasonText}</div>
                  <div className="mt-0.5 font-mono text-[11.5px] text-ink-dim">
                    {/*
                     * Which kind of ground it is, not only what it says: the prover exhausting the
                     * space is a different sort of fact from a mechanism this package reports on
                     * without verifying, and the two read the same without this.
                     */}
                    {row.proved ? "decided by the prover" : (row.reason ?? "reported")}
                  </div>
                </td>
                <td className="px-5 py-4 font-mono text-[12px] text-ink-muted">
                  {row.domainIds.join(", ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </Section>
  );
}

/** The file itself: one link, the real byte count, and what is in it. */
function TheFile({
  state,
}: {
  readonly state: Extract<PassportState, { kind: "built" }>;
}): JSX.Element {
  const bytes = Buffer.byteLength(state.body, "utf8");
  return (
    <Card className="px-6 py-5">
      <MonoLabel>The file</MonoLabel>
      <p className="mt-2 text-[13px] leading-[1.55] text-ink-muted">
        One JSON document, signed by this deployment. It verifies on its own: a reader needs the
        public key and nothing of ours.
      </p>
      <a
        href="/api/evidence"
        download
        data-testid="download"
        className="mt-4 inline-flex items-center gap-2 rounded-lg bg-accent px-5 py-2.5 text-[13.5px] font-semibold text-beige-surface hover:bg-accent-strong"
      >
        Download the report
      </a>
      <dl className="mt-4 flex flex-col gap-2.5 border-t border-beige-line-soft pt-4">
        <Field label="Size" value={`${String(bytes)} bytes`} />
        <Field label="Signed at" value={utcInstant(state.passport.producedAt)} />
        <Field
          label="Built in this process"
          value={utcInstant(new Date(state.settledAt).toISOString())}
        />
        <Field label="Signing key" value={state.passport.signature?.keyId ?? "unsigned"} mono />
      </dl>
    </Card>
  );
}

function Field({
  label,
  value,
  mono = false,
}: {
  readonly label: string;
  readonly value: string;
  readonly mono?: boolean;
}): JSX.Element {
  return (
    <div>
      <dt className="text-[11.5px] font-medium tracking-[0.04em] text-ink-soft uppercase">
        {label}
      </dt>
      <dd
        className={cn(
          "mt-0.5 text-[13px] text-ink-strong",
          mono && "font-mono text-[12px] break-all",
        )}
      >
        {value}
      </dd>
    </div>
  );
}

/** Which documents are inside, and which attestations could ever have one behind them. */
function Nested({
  rows,
  attestations,
}: {
  readonly rows: readonly NestedRow[];
  readonly attestations: readonly { readonly key: string; readonly backable: boolean }[];
}): JSX.Element {
  return (
    <Card className="px-6 py-5">
      <MonoLabel>Documents inside</MonoLabel>
      <ul className="mt-3 flex flex-col gap-3">
        {rows.map((row) => (
          <li key={row.label} data-testid="nested" data-present={row.present}>
            <div className="flex items-center gap-2">
              <StatusPill tone={row.present ? "ok" : "neutral"}>
                {row.present ? "carried" : "absent"}
              </StatusPill>
              <span className="text-[13px] font-medium text-ink-strong">{row.label}</span>
            </div>
            <div className="mt-0.5 font-mono text-[11.5px] text-ink-dim">{row.detail}</div>
          </li>
        ))}
      </ul>
      <div className="mt-4 border-t border-beige-line-soft pt-4">
        <MonoLabel>Attestations recorded</MonoLabel>
        <ul className="mt-2 flex flex-col gap-1">
          {attestations.map((attestation) => (
            <li
              key={attestation.key}
              data-testid="attestation"
              data-backable={attestation.backable}
              className="font-mono text-[11.5px] text-ink-muted"
            >
              {attestation.key}
              {attestation.backable ? "" : " · the producer's word, no document possible"}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function KeySeparately(): JSX.Element {
  return (
    <Card className="px-6 py-5">
      <MonoLabel>Send the key separately</MonoLabel>
      <p className="mt-2 text-[13px] leading-[1.55] text-ink-muted">
        To check the signature your regulator needs the public key of this deployment. Send it
        through a different channel than the report: if one channel is intercepted, the proof still
        holds.
      </p>
    </Card>
  );
}
