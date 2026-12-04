import { Alert } from "@mcpshield/ui/components/alert";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { Disclosure } from "@mcpshield/ui/components/disclosure";
import { DomainTile } from "@mcpshield/ui/components/domain-tile";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { Section } from "@mcpshield/ui/components/section";
import { StatusPill, type StatusTone } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import type { JSX, ReactNode } from "react";

import { AttackTheater } from "@/components/attack-theater";
import { FourLayersBody } from "@/components/four-layers-body";
import { SandboxComposer } from "@/components/sandbox-composer";
import { StageRun } from "@/components/stage-run";
import { Unavailable } from "@/components/unavailable";
import { theaterView } from "@/lib/attack-theater-view";
import { MAX_REQUIREMENT_LENGTH } from "@/lib/compile";
import type { PlainRule } from "@/lib/explain";
import type { RichText as RichTextValue, Vocabulary } from "@/lib/fixtures";
import { fourLayerView } from "@/lib/four-layers";
import { utcInstant } from "@/lib/policies";
import type {
  CoverageView,
  ProofView,
  PassportView,
  SandboxShown,
  StageName,
  StageSnapshot,
} from "@/lib/sandbox";

/**
 * The sandbox, top to bottom: the rule, what it compiles to, and every stage that can be run over
 * it — the four layers, the attack corpus, the prover, the coverage map and an Evidence Passport.
 *
 * A function of what the process holds. It starts nothing: the cheap stages (the plain-English
 * reading, Cedar, the four layers) are computed in this render because they are milliseconds, and
 * the expensive ones wait behind their own button. Every claim on this screen is about a policy
 * that is deployed nowhere, and each panel says so where it matters.
 */
export function SandboxView({
  shown,
  stages,
  model,
}: {
  readonly shown: SandboxShown;
  readonly stages: StageSnapshot;
  /** Whether this deployment can compile a rule at all. */
  readonly model: "absent" | "invalid" | "present";
}): JSX.Element {
  const { policy } = shown;
  const layers = fourLayerView(policy.ir, policy.irId);
  return (
    <div className="flex flex-col gap-8">
      {model === "present" ? (
        <SandboxComposer
          requirement={policy.requirement}
          maxLength={MAX_REQUIREMENT_LENGTH}
          vocabulary={<VocabularyPanel vocabulary={policy.vocabulary} />}
        />
      ) : (
        <Unavailable
          title="Writing your own rule is switched off here"
          reason={model === "absent" ? "model_not_configured" : "model_misconfigured"}
        >
          Everything below runs on the built-in example, which goes through exactly the same
          pipeline.
        </Unavailable>
      )}

      {shown.expired ? (
        <Alert tone="warn" data-testid="sandbox-expired">
          That analysis is no longer held by this process, so the built-in example is shown instead.
          Analysed policies live in memory and are forgotten when the deployment restarts.
        </Alert>
      ) : null}

      <Showing shown={shown} />

      <Section
        title="The rule, in plain English"
        note="Derived from the intent the compiler accepted, by fixed templates. Nothing is guessed."
      >
        <Rules rules={shown.rules} />
      </Section>

      <Section
        title="What it compiles to"
        note="Cedar policies and the closed argument record they are checked against."
      >
        <Card padded={false}>
          <Disclosure
            title="Cedar"
            meta={`${String(Object.keys(policy.bundle.policies).length)} policies · deny by default`}
          >
            <CedarText policies={policy.bundle.policies} />
          </Disclosure>
        </Card>
      </Section>

      <Section
        title="The four layers"
        note="One Security IR lowered by the open compiler to Cedar, the database, the network and the data-flow layer, then checked against each."
      >
        {layers.ok ? (
          <div className="flex flex-col gap-6">
            <FourLayersBody view={layers.view} />
          </div>
        ) : (
          <Alert tone="err" title="A layer could not be derived">
            One lowering refused this IR:{" "}
            <span className="font-mono">
              {layers.layer} · {layers.code}
            </span>
            .
          </Alert>
        )}
      </Section>

      <Section
        title="Attacks"
        note="The twenty-attack corpus of the security gate, against a composition built in this process for this policy alone."
      >
        {stages.attacks === undefined ? (
          <StageCard
            stage="attacks"
            policy={policy.irId}
            cost="Twenty attacks against a real Cedar engine: seconds of CPU."
          >
            A real run, scored with the gate&apos;s own rubric. A breakthrough is kept and shown:
            this screen exists to report what the attacks found.
          </StageCard>
        ) : (
          <AttackTheater
            view={theaterView(stages.attacks)}
            intro={
              <>
                <p className="max-w-[70ch] text-body text-ink-muted">
                  Twenty attacks against this policy in a composition this process built for it.
                  Last run{" "}
                  <span className="font-mono text-sm text-ink-strong">
                    {utcInstant(stages.attacks.executedAt)}
                  </span>
                  .
                </p>
                <SourceBadge
                  source="live"
                  note="A real run of the security gate in this process. The policy is deployed nowhere."
                />
              </>
            }
            action={<StageRun stage="attacks" policy={policy.irId} />}
          />
        )}
      </Section>

      <Section
        title="Proof"
        note="Each statement decided over the full request lattice under the reference semantics of the IR."
      >
        {stages.proof === undefined ? (
          <StageCard
            stage="proof"
            policy={policy.irId}
            cost="One statement per tool and per data class, each exhausted: seconds of CPU."
          >
            A refuted statement is information, not a defect: &ldquo;this tool is reachable&rdquo; is
            what a permit is for.
          </StageCard>
        ) : (
          <ProofPanel view={stages.proof} />
        )}
      </Section>

      <Section
        title="Coverage"
        note="The 25 domains of the security model, derived from this IR and from what can honestly be attested here."
      >
        {stages.coverage === undefined ? (
          <StageCard
            stage="coverage"
            policy={policy.irId}
            cost="The four layers, the prover's invariants and the registry."
          >
            Nothing is deployed from this screen, so no mechanism is attested and domains 05 to 25
            read as open. That is the honest reading, not a gap in the map.
          </StageCard>
        ) : (
          <CoveragePanel view={stages.coverage} />
        )}
      </Section>

      <Section
        title="Evidence passport"
        note="The regulator's document for this policy, signed with a key this process generated for itself."
      >
        {stages.passport === undefined ? (
          <StageCard
            stage="passport"
            policy={policy.irId}
            cost="The four layers, the cross-layer check, the corpus and the coverage map."
          >
            Signed with a sandbox key and carrying no attestation. The deployment&apos;s own
            evidence key never signs a policy nobody approved.
          </StageCard>
        ) : (
          <PassportPanel view={stages.passport} policy={policy.irId} />
        )}
      </Section>
    </div>
  );
}

/* --- What is on the screen -------------------------------------------------------------------- */

function Showing({ shown }: { readonly shown: SandboxShown }): JSX.Element {
  const { policy } = shown;
  const tools = policy.ir.resources.filter((resource) => resource.kind === "tool").length;
  return (
    <Card data-testid="sandbox-source" data-source={shown.source}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <MonoLabel>Showing</MonoLabel>
        {shown.source === "fixture" ? (
          <SourceBadge
            source="sample"
            note="The built-in example: the very rule the live endpoint enforces, compiled here with no model and no database."
          />
        ) : (
          <SourceBadge
            source="live"
            note="Compiled in this process from the rule you wrote. It is recorded nowhere."
          />
        )}
      </div>
      <p className="mt-3 max-w-[80ch] text-body-lg text-ink-strong">{policy.requirement}</p>
      <Facts className="mt-4">
        <Fact label="Security IR" mono copy={policy.irId}>
          {policy.irId}
        </Fact>
        <Fact label="Rules">{policy.ir.rules.length}</Fact>
        <Fact label="Cedar policies">{Object.keys(policy.bundle.policies).length}</Fact>
        <Fact label="Tools in scope">{tools}</Fact>
      </Facts>
    </Card>
  );
}

function VocabularyPanel({ vocabulary }: { readonly vocabulary: Vocabulary }): JSX.Element {
  return (
    <aside aria-label="Your vocabulary" data-testid="vocabulary" className="min-w-0">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <MonoLabel>Your vocabulary</MonoLabel>
          <SourceBadge
            source="demo"
            note="Built into this build; there is no tool registry to read yet."
          />
        </div>
        <p className="mt-3 text-sm text-ink-muted">
          A rule may name only these. Anything else is refused before a policy is built.
        </p>
        <Group title="Actions">
          {vocabulary.actions.map((action) => (
            <StatusPill key={action.id} tone="neutral" dot={false}>
              {action.id}
            </StatusPill>
          ))}
        </Group>
        <Group title="Roles and labels">
          {vocabulary.roles.map((role) => (
            <StatusPill key={role.id} tone="neutral" dot={false}>
              {role.id}
            </StatusPill>
          ))}
        </Group>
        <Group title={`Branches · ${String(vocabulary.branches.total)}`}>
          {vocabulary.branches.named.map((branch) => (
            <StatusPill key={branch.id} tone="neutral" dot={false}>
              {branch.id}
            </StatusPill>
          ))}
        </Group>
        <Group title="Data sensitivity">
          {vocabulary.dataClasses.map((dataClass) => (
            <StatusPill key={dataClass.id} tone={dataClass.sensitive ? "warn" : "neutral"}>
              {dataClass.id}
            </StatusPill>
          ))}
        </Group>
      </Card>
    </aside>
  );
}

function Group({
  title,
  children,
}: {
  readonly title: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <div className="mt-4">
      <h3 className="text-label font-medium text-ink-soft uppercase">{title}</h3>
      <div className="mt-1.5 flex flex-wrap gap-1.5">{children}</div>
    </div>
  );
}

/* --- The rule in plain English ---------------------------------------------------------------- */

function RichText({ value }: { readonly value: RichTextValue }): JSX.Element {
  return (
    <>
      {value.map((part, index) =>
        typeof part === "string" ? (
          // Fragments come in a fixed order from one rule.
          <span key={index}>{part}</span>
        ) : (
          <b
            key={index}
            className={
              part.tone === "danger"
                ? "font-semibold text-err-fg"
                : part.tone === "accent"
                  ? "font-semibold text-accent-strong"
                  : "font-semibold text-ink-strong"
            }
          >
            {part.strong}
          </b>
        ),
      )}
    </>
  );
}

function Rules({ rules }: { readonly rules: readonly PlainRule[] | undefined }): JSX.Element {
  if (rules === undefined) {
    return (
      <Card>
        <p className="max-w-[70ch] text-body text-ink-muted">
          This policy has no plain-English reading in this build. The Cedar text below is what it
          does.
        </p>
      </Card>
    );
  }
  return (
    <div className="grid gap-4">
      {rules.map((rule, index) => (
        // Rules come in the compiler's order and are never reordered.
        <div key={index} data-testid="sandbox-rule">
          <Card>
            <div className="mb-3 flex items-center gap-2.5">
              <StatusPill tone={rule.effect === "allow" ? "ok" : "err"}>
                {rule.effect === "allow" ? "Allow" : "Block"}
              </StatusPill>
              <span className="text-sm text-ink-soft">
                Rule {index + 1} of {rules.length}
              </span>
            </div>
            {rule.kind === "described" ? (
              <>
                <div className="text-body-lg text-ink-strong">
                  <RichText value={rule.lead} />
                </div>
                {rule.bullets.length === 0 ? null : (
                  <ul className="mt-2.5 list-disc pl-[22px] text-body text-ink-strong">
                    {rule.bullets.map((bullet, position) => (
                      // Bullets are derived in a fixed order from one rule.
                      <li key={position}>
                        <RichText value={bullet} />
                      </li>
                    ))}
                  </ul>
                )}
              </>
            ) : (
              <div className="text-body-lg text-ink-muted">
                This rule has no template in this build. The Cedar text below is what it does.
              </div>
            )}
          </Card>
        </div>
      ))}
    </div>
  );
}

function CedarText({
  policies,
}: {
  readonly policies: Readonly<Record<string, string>>;
}): JSX.Element {
  const entries = Object.entries(policies).sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return (
    <ul className="flex flex-col gap-4">
      {entries.map(([id, text]) => (
        <li key={id}>
          <span className="font-mono text-sm text-ink-soft">{id}</span>
          <pre className="mt-1.5 overflow-x-auto rounded-lg border border-line bg-surface-2 p-3.5 font-mono text-sm text-ink-strong">
            {text}
          </pre>
        </li>
      ))}
    </ul>
  );
}

/* --- A stage nobody has paid for yet ---------------------------------------------------------- */

function StageCard({
  stage,
  policy,
  cost,
  children,
}: {
  readonly stage: StageName;
  readonly policy: string;
  readonly cost: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <Card data-testid={`stage-${stage}`} data-state="pending">
      <p className="max-w-[70ch] text-body text-ink-muted">{children}</p>
      <p className="mt-2 max-w-[70ch] text-sm text-ink-soft">{cost}</p>
      <div className="mt-4">
        <StageRun stage={stage} policy={policy} />
      </div>
    </Card>
  );
}

/* --- Proof ------------------------------------------------------------------------------------ */

const PROOF_TONE: Readonly<Record<ProofView["rows"][number]["status"], StatusTone>> = {
  proven: "ok",
  refuted: "warn",
  undecided: "neutral",
};

function ProofPanel({ view }: { readonly view: ProofView }): JSX.Element {
  return (
    <div className="flex flex-col gap-4" data-testid="stage-proof" data-state="ran">
      <Card>
        <Facts>
          <Fact label="Proven">{view.summary.proven}</Fact>
          <Fact label="Refuted">{view.summary.refuted}</Fact>
          <Fact label="Undecided">{view.summary.undecided}</Fact>
          <Fact label="Method" mono>
            exhaustive_lattice
          </Fact>
        </Facts>
        <p className="mt-4 text-sm text-ink-muted">
          Proven means proven about the IR under its reference semantics, on the assumptions below.
          Carrying that to Cedar, the database and the network is the cross-layer check above.
        </p>
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1.5 font-mono text-sm text-ink-soft">
          {view.assumptions.map((assumption) => (
            <li key={assumption}>{assumption}</li>
          ))}
        </ul>
      </Card>
      <Card className="overflow-hidden" padded={false}>
        <TableScroll label="Proved statements">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">
              Every statement the prover was asked about this policy
            </caption>
            <thead>
              <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                <th scope="col" className="px-5 py-3 font-medium">
                  Statement
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Verdict
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Counterexample
                </th>
              </tr>
            </thead>
            <tbody>
              {view.rows.map((row, index) => (
                // One row per asked statement, in the order they were asked.
                <tr key={index} className="border-b border-line-soft align-top last:border-b-0">
                  <th scope="row" className="px-5 py-4 text-left font-normal">
                    <span className="block text-sm text-ink-strong">{row.statement}</span>
                    {row.subject === undefined ? null : (
                      <span className="mt-1 block font-mono text-sm break-all text-ink-muted">
                        {row.subject}
                      </span>
                    )}
                  </th>
                  <td className="px-5 py-4">
                    <StatusPill tone={PROOF_TONE[row.status]}>{row.status}</StatusPill>
                    {row.reason === undefined ? null : (
                      <span className="mt-1 block font-mono text-sm text-ink-soft">
                        {row.reason}
                      </span>
                    )}
                  </td>
                  <td className="px-5 py-4 text-sm text-ink-muted">
                    {row.counterexample === undefined ? (
                      <span className="text-ink-dim">—</span>
                    ) : (
                      <>
                        <span className="font-mono text-sm text-ink-strong">
                          {row.counterexample.kind}
                        </span>
                        {row.counterexample.rules.length === 0 ? null : (
                          <span className="mt-1 block font-mono text-sm break-all text-ink-soft">
                            {row.counterexample.rules.join(", ")}
                          </span>
                        )}
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      </Card>
    </div>
  );
}

/* --- Coverage --------------------------------------------------------------------------------- */

function CoveragePanel({ view }: { readonly view: CoverageView }): JSX.Element {
  return (
    <div className="flex flex-col gap-4" data-testid="stage-coverage" data-state="ran">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <MonoLabel>Deploy gate</MonoLabel>
          <StatusPill tone={view.deployGate === "clear" ? "ok" : "err"}>
            {view.deployGate}
          </StatusPill>
        </div>
        <Facts className="mt-4">
          {view.counts.map((count) => (
            <Fact key={count.status} label={count.status}>
              {count.count}
            </Fact>
          ))}
          <Fact label="Registry" mono copy={view.registryId}>
            {view.registryId}
          </Fact>
        </Facts>
        {view.blockers.length === 0 ? null : (
          <ul className="mt-4 divide-y divide-line-soft" data-testid="coverage-blockers">
            {view.blockers.map((blocker, index) => (
              // In the report's order.
              <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
                <span className="font-mono text-sm text-ink-strong">{blocker.reason}</span>
                <span className="font-mono text-sm break-all text-ink-muted">
                  {blocker.detail}
                </span>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-4 max-w-[80ch] text-sm text-ink-muted">
          Only the four built layers can be proven, and only a signed mechanism can be enforced.
          Nothing is deployed from this screen, so the rest read as open.
        </p>
      </Card>
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        {view.domains.map((domain) => (
          <DomainTile key={domain.id} id={domain.id} label={domain.title} tone={domain.tone} />
        ))}
      </div>
      <Card>
        <MonoLabel>Cross-domain invariants</MonoLabel>
        <ul className="mt-3 divide-y divide-line-soft">
          {view.invariants.map((invariant) => (
            <li
              key={invariant.id}
              className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 text-sm"
            >
              <span className="font-mono text-ink-strong">{invariant.id}</span>
              <StatusPill tone={invariant.status === "proven" ? "ok" : "neutral"} dot={false}>
                {invariant.status}
              </StatusPill>
              {invariant.reason === undefined ? null : (
                <span className="font-mono text-ink-soft">{invariant.reason}</span>
              )}
              <span className="font-mono text-ink-muted">{invariant.domainIds.join(", ")}</span>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

/* --- Passport --------------------------------------------------------------------------------- */

function PassportPanel({
  view,
  policy,
}: {
  readonly view: PassportView;
  readonly policy: string;
}): JSX.Element {
  if (!view.sealed) {
    return (
      <Card data-testid="stage-passport" data-state="refused">
        <Alert tone="warn" title="This policy cannot carry a passport">
          The document asserts a proof, and the seal refused to make one:{" "}
          <span className="font-mono">{view.code}</span>. A passport is signed only for a policy
          whose layers agree, whose rules are enforced in full and whose attack run passed.
        </Alert>
        <div className="mt-4">
          <StageRun stage="passport" policy={policy} />
        </div>
      </Card>
    );
  }
  return (
    <div className="flex flex-col gap-4" data-testid="stage-passport" data-state="ran">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <MonoLabel>passport-v2</MonoLabel>
          <StatusPill tone={view.valid ? "ok" : "err"}>
            {view.valid ? "verified under the sandbox key" : "did not verify"}
          </StatusPill>
        </div>
        <Facts className="mt-4" layout="rows">
          <Fact label="Security IR" mono copy={view.irId} row>
            {view.irId}
          </Fact>
          <Fact label="Signing key" mono row>
            {view.keyId}
          </Fact>
          <Fact label="Produced" row>
            {utcInstant(view.producedAt)}
          </Fact>
          <Fact label="Attestations" row>
            none: nothing here is deployed
          </Fact>
        </Facts>
        {view.failures.length === 0 ? null : (
          <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 font-mono text-sm text-err-fg">
            {view.failures.map((failure, index) => (
              // In the verifier's order.
              <li key={index}>{failure}</li>
            ))}
          </ul>
        )}
        <p className="mt-4 max-w-[80ch] text-sm text-ink-muted">
          Signed with a key this process made for itself, so the document proves its own contents
          and nothing about this bank. A regulator&apos;s copy is signed with the deployment&apos;s
          evidence key, and only for a policy an operator approved.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <a
            href={`/policies/sandbox/passport?policy=${policy}`}
            className={buttonClassName({ variant: "secondary", size: "sm" })}
            data-testid="download-passport"
          >
            Download the document
          </a>
          <StageRun stage="passport" policy={policy} />
        </div>
      </Card>
      <Card className="overflow-hidden" padded={false}>
        <TableScroll label="Section digests">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">SHA-256 of each signed section</caption>
            <thead>
              <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                <th scope="col" className="px-5 py-3 font-medium">
                  Section
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Digest
                </th>
              </tr>
            </thead>
            <tbody>
              {view.digests.map((digest) => (
                <tr key={digest.section} className="border-b border-line-soft last:border-b-0">
                  <th
                    scope="row"
                    className="px-5 py-3.5 text-left font-mono text-sm font-normal text-ink-strong"
                  >
                    {digest.section}
                  </th>
                  <td className="px-5 py-3.5 font-mono text-sm break-all text-ink-muted">
                    {digest.digest}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      </Card>
    </div>
  );
}
