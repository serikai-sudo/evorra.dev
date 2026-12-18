"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { CopyButton } from "@mcpshield/ui/components/copy-button";
import { Field, Input, Select } from "@mcpshield/ui/components/field";
import { useActionState, useState, type JSX, type ReactNode } from "react";

import { submitApplicationAction } from "@/app/apply/actions";
import { HANDOFF_COPY } from "@/lib/apply-status-view";
import type { IntakeField } from "@/lib/application-intake";
import {
  APPLY_FIELDS,
  FIELD_ERROR_TEXT,
  fieldsNeedFixTitle,
  fieldTag,
  INITIAL_APPLY_STATE,
  OTHER_COUNTRY,
  OUTCOME_COPY,
  retryAfterSeconds,
  UNAVAILABLE_COPY,
  valueEcho,
  type ApplyState,
  type ApplyValues,
} from "@/lib/apply-view";
import { ISO_COUNTRIES } from "@/lib/iso-countries";

type Tone = "success" | "info" | "warn" | "err";

const TONE: Readonly<Record<Tone, { circle: string; label: string }>> = {
  success: {
    circle: "border-success-line bg-success-bg text-success-fg",
    label: "text-success-fg",
  },
  info: { circle: "border-info-line bg-info-bg text-info-fg", label: "text-info-fg" },
  warn: { circle: "border-warn-line bg-warn-bg text-warn-fg", label: "text-warn-fg" },
  err: { circle: "border-err-line bg-err-bg text-err-fg", label: "text-err-fg" },
};

/** The four glyphs of the artboard, drawn inline: there is no icon font in an air-gapped build. */
function ToneGlyph({ tone }: Readonly<{ tone: Tone }>): JSX.Element {
  if (tone === "success") {
    return (
      <svg aria-hidden="true" width={14} height={14} viewBox="0 0 24 24" fill="none">
        <path d="M5 12.5l4.5 4.5L19 7.5" stroke="currentColor" strokeWidth={2.5} />
      </svg>
    );
  }
  if (tone === "warn") {
    return (
      <svg aria-hidden="true" width={14} height={14} viewBox="0 0 24 24" fill="none">
        <circle cx={12} cy={12} r={8.5} stroke="currentColor" strokeWidth={2} />
        <path d="M12 7.5V12l3 2" stroke="currentColor" strokeWidth={2} />
      </svg>
    );
  }
  return (
    <span aria-hidden="true" className="font-mono text-sm font-bold">
      !
    </span>
  );
}

/** One answer of the artboard "After Submit": a circle, the mono class label, a title, a body. */
function OutcomeCard({
  tone,
  label,
  title,
  status,
  children,
  footer,
}: Readonly<{
  tone: Tone;
  label: string;
  title: string;
  status: ApplyState["status"];
  children: ReactNode;
  footer: ReactNode;
}>): JSX.Element {
  return (
    <Card
      className="flex flex-col gap-4"
      data-testid="apply-outcome"
      data-status={status}
      role={tone === "err" || tone === "warn" ? "alert" : "status"}
    >
      <div className="flex items-center gap-3">
        <span
          className={`flex size-8 items-center justify-center rounded-full border ${TONE[tone].circle}`}
        >
          <ToneGlyph tone={tone} />
        </span>
        <span className={`font-mono text-label uppercase ${TONE[tone].label}`}>{label}</span>
      </div>
      <h2 className="font-display text-h2 font-bold text-ink-strong">{title}</h2>
      <div className="text-body text-ink">{children}</div>
      <div className="border-t border-line-soft pt-4 text-sm text-ink-soft">{footer}</div>
    </Card>
  );
}

function canonicalShown(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * The status link, handed over once. Shown on this screen and nowhere else: the register keeps the
 * application, not the link, so a reload of this page cannot show it again.
 */
function StatusHandoff({ statusLink }: Readonly<{ statusLink: string | undefined }>): JSX.Element {
  if (statusLink === undefined) {
    return (
      <Alert tone="warn" data-testid="apply-status-link-missing">
        {HANDOFF_COPY.missing}
      </Alert>
    );
  }
  return (
    <section
      aria-label={HANDOFF_COPY.title}
      className="flex flex-col gap-4 rounded-xl bg-cosmos-bg px-5 py-5 text-cosmos-text sm:px-6"
      data-testid="apply-status-handoff"
    >
      <div className="flex flex-col gap-1.5">
        <span className="font-mono text-label uppercase text-cosmos-text-muted">
          {HANDOFF_COPY.label}
        </span>
        <h3 className="text-body font-semibold text-cosmos-text">{HANDOFF_COPY.title}</h3>
        <p className="text-sm text-cosmos-text-muted">{HANDOFF_COPY.body}</p>
      </div>
      <div className="flex min-w-0 items-center gap-3 rounded-lg border border-cosmos-line px-3.5 py-2.5">
        <a
          href={statusLink}
          className="min-w-0 flex-1 truncate font-mono text-sm text-cosmos-text-muted underline-offset-2 hover:underline"
          data-testid="apply-status-link"
        >
          {statusLink}
        </a>
        <CopyButton value={statusLink} label="Copy" />
      </div>
    </section>
  );
}

function SubmittedCard({
  values,
  applicationId,
  statusLink,
}: Readonly<{
  values: ApplyValues;
  applicationId: string;
  statusLink: string | undefined;
}>): JSX.Element {
  const copy = OUTCOME_COPY.submitted;
  return (
    <div className="flex flex-col gap-5">
      <OutcomeCard
        tone="success"
        label={copy.label}
        title={copy.title}
        status="submitted"
        footer={
          <dl className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <dt>Reference</dt>
              <dd className="flex items-center gap-2">
                <code className="font-mono text-sm text-ink-strong" data-testid="apply-reference">
                  {applicationId}
                </code>
                <CopyButton value={applicationId} label="Copy" />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt>State</dt>
              <dd className="font-mono text-sm text-accent-strong">collecting</dd>
            </div>
            <p className="pt-1">{copy.footnote}</p>
          </dl>
        }
      >
        We&apos;re screening <strong className="font-semibold">{values.orgLegalName.trim()}</strong>{" "}
        now. The decision, approval or refusal, is recorded against this reference.
      </OutcomeCard>
      <StatusHandoff statusLink={statusLink} />
    </div>
  );
}

function AlreadyAppliedCard({ values }: Readonly<{ values: ApplyValues }>): JSX.Element {
  const copy = OUTCOME_COPY.already_applied;
  return (
    <OutcomeCard
      tone="info"
      label={copy.label}
      title={copy.title}
      status="already_applied"
      footer={copy.footnote}
    >
      <strong className="font-semibold">{canonicalShown(values.applicantSub)}</strong> is already
      waiting on a decision. The platform keeps one live application per address, so nothing new was
      created.
    </OutcomeCard>
  );
}

function RateLimitedCard({ retryAfterMs }: Readonly<{ retryAfterMs: number }>): JSX.Element {
  const copy = OUTCOME_COPY.rate_limited;
  return (
    <OutcomeCard
      tone="warn"
      label={copy.label}
      title={copy.title}
      status="rate_limited"
      footer={
        <div className="flex items-center justify-between gap-2">
          <span>Retry after</span>
          <span className="font-mono text-ink-strong" data-testid="apply-retry-after">
            {retryAfterSeconds(retryAfterMs)}s
          </span>
        </div>
      }
    >
      {copy.body}
    </OutcomeCard>
  );
}

function InvalidCard({
  values,
  errors,
}: Readonly<{
  values: ApplyValues;
  errors: Extract<ApplyState, { status: "invalid_input" }>["fieldErrors"];
}>): JSX.Element {
  const copy = OUTCOME_COPY.invalid_input;
  const fields = APPLY_FIELDS.filter((field) => errors[field] !== undefined);
  return (
    <OutcomeCard
      tone="err"
      label={copy.label}
      title={fieldsNeedFixTitle(fields.length)}
      status="invalid_input"
      footer={copy.footnote}
    >
      <ul className="flex flex-col gap-1.5">
        {fields.map((field) => {
          const error = errors[field];
          if (error === undefined) return null;
          const echo = valueEcho(error, values);
          return (
            <li key={field} className="grid grid-cols-[auto_1fr] gap-x-2">
              <span className="font-mono text-sm text-err-fg">
                {fieldTag(field, values.orgIdentifierType)}
              </span>
              <span>
                {FIELD_ERROR_TEXT[error]}
                {echo === undefined ? null : (
                  <>
                    {" "}
                    <span className="font-mono text-sm text-err-fg">{echo}</span>
                  </>
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </OutcomeCard>
  );
}

function errorFor(state: ApplyState, field: IntakeField): string | undefined {
  if (state.status !== "invalid_input") return undefined;
  const error = state.fieldErrors[field];
  return error === undefined ? undefined : FIELD_ERROR_TEXT[error];
}

/**
 * The public application, laid out as the artboard "Main": five fields in its order, the
 * registration number behind a segmented choice of register, the slug behind its prefix.
 *
 * Every control is a native one, so the form submits without script; the segmented control is two
 * radios. What was typed comes back in the action's state and is put back as the default value:
 * React resets a form after its action, and a 422 is not fixed on an empty form.
 */
export function ApplyForm(): JSX.Element {
  const [state, action, pending] = useActionState(submitApplicationAction, INITIAL_APPLY_STATE);
  const values = state.values;
  const [identifierType, setIdentifierType] = useState(values.orgIdentifierType);
  const [countryChoice, setCountryChoice] = useState(values.orgCountryChoice);

  if (state.status === "submitted") {
    return (
      <SubmittedCard
        values={values}
        applicationId={state.applicationId}
        statusLink={state.statusLink}
      />
    );
  }
  if (state.status === "already_applied") {
    return <AlreadyAppliedCard values={values} />;
  }

  const generic = identifierType === "generic";
  const segment =
    "flex cursor-pointer items-center px-4 py-2 text-sm font-semibold text-ink transition-colors has-[:checked]:bg-accent has-[:checked]:text-accent-fg has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent-ring";

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-col gap-2">
        <h1 className="font-display text-h1 font-bold text-ink-strong">Apply for a workspace</h1>
        <p className="text-body text-ink-muted">
          One live application per address. Fields marked with the mono hint are checked exactly as
          shown.
        </p>
      </header>

      {state.status === "rate_limited" ? (
        <RateLimitedCard retryAfterMs={state.retryAfterMs} />
      ) : null}
      {state.status === "invalid_input" ? (
        <InvalidCard values={values} errors={state.fieldErrors} />
      ) : null}
      {state.status === "unavailable" ? (
        <Alert tone="err" data-testid="apply-unavailable">
          {UNAVAILABLE_COPY}
        </Alert>
      ) : null}

      <form action={action} className="flex flex-col gap-5" noValidate data-testid="apply-form">
        <Field
          label="Contact email"
          hint="Becomes the applicant of record. Lower-cased; one live application per address."
          error={errorFor(state, "applicantSub")}
        >
          {(control) => (
            <Input
              {...control}
              name="applicantSub"
              type="email"
              autoComplete="email"
              placeholder="founder@acme-bank.kz"
              defaultValue={values.applicantSub}
            />
          )}
        </Field>

        <Field label="Organization legal name" error={errorFor(state, "orgLegalName")}>
          {(control) => (
            <Input
              {...control}
              name="orgLegalName"
              autoComplete="organization"
              placeholder="Acme Bank JSC"
              defaultValue={values.orgLegalName}
            />
          )}
        </Field>

        <div className="grid gap-5 sm:grid-cols-[180px_1fr]">
          <Field label="Country" hint="ISO 3166-1" error={errorFor(state, "orgCountry")}>
            {(control) => (
              <div className="flex flex-col gap-2">
                <Select
                  {...control}
                  name="orgCountryChoice"
                  value={countryChoice}
                  onChange={(event) => {
                    setCountryChoice(event.target.value);
                  }}
                >
                  {ISO_COUNTRIES.map((country) => (
                    <option key={country.code} value={country.code}>
                      {country.code}, {country.name}
                    </option>
                  ))}
                  <option value={OTHER_COUNTRY}>Other…</option>
                </Select>
                <Input
                  name="orgCountryOther"
                  aria-label="Country code, two letters"
                  maxLength={2}
                  placeholder="XX"
                  autoCapitalize="characters"
                  hidden={countryChoice !== OTHER_COUNTRY}
                  defaultValue={values.orgCountryOther}
                  onInput={(event) => {
                    event.currentTarget.value = event.currentTarget.value.toUpperCase();
                  }}
                  className="font-mono"
                  data-testid="apply-country-other"
                />
              </div>
            )}
          </Field>

          <Field
            label="Registration identifier"
            hint={
              generic ? (
                <>The number your jurisdiction&apos;s register issued, up to 64 characters.</>
              ) : (
                <>
                  A Kazakh <span className="font-mono text-accent-strong">BIN</span> is exactly 12
                  digits. Switch to <em>Other</em> for a foreign register number.
                </>
              )
            }
            error={errorFor(state, "orgIdentifierValue") ?? errorFor(state, "orgIdentifierType")}
          >
            {(control) => (
              <div className="flex flex-col gap-2">
                <div
                  role="radiogroup"
                  aria-label="Register"
                  className="inline-flex self-start overflow-hidden rounded-lg border border-line-strong"
                  data-testid="apply-register"
                >
                  <label className={segment}>
                    <input
                      type="radio"
                      name="orgIdentifierType"
                      value="kz_bin"
                      className="sr-only"
                      checked={!generic}
                      onChange={() => {
                        setIdentifierType("kz_bin");
                      }}
                    />
                    Kazakh BIN
                  </label>
                  <label className={`${segment} border-l border-line-strong`}>
                    <input
                      type="radio"
                      name="orgIdentifierType"
                      value="generic"
                      className="sr-only"
                      checked={generic}
                      onChange={() => {
                        setIdentifierType("generic");
                      }}
                    />
                    Other jurisdiction
                  </label>
                </div>
                <Input
                  {...control}
                  name="orgIdentifierValue"
                  inputMode={generic ? "text" : "numeric"}
                  maxLength={generic ? 64 : 12}
                  placeholder={generic ? "HRB 12345" : "971240001315"}
                  defaultValue={values.orgIdentifierValue}
                  className="font-mono"
                />
              </div>
            )}
          </Field>
        </div>

        <Field
          label="Requested workspace address"
          hint="Lower-case letters, digits and single hyphens, up to 63 characters. Asked for, not reserved: the first approved application to use it takes it."
          error={errorFor(state, "requestedWorkspaceSlug")}
        >
          {(control) => (
            <div className="flex">
              <span
                aria-hidden="true"
                className="flex items-center rounded-l-lg border border-r-0 border-line-strong bg-surface-2 px-3 font-mono text-sm text-ink-muted"
              >
                evorra.dev/
              </span>
              <Input
                {...control}
                name="requestedWorkspaceSlug"
                autoComplete="off"
                spellCheck={false}
                maxLength={63}
                placeholder="acme-bank"
                defaultValue={values.requestedWorkspaceSlug}
                className="rounded-l-none font-mono"
              />
            </div>
          )}
        </Field>

        <div className="flex flex-col gap-4 pt-1 sm:flex-row sm:items-center">
          <Button type="submit" loading={pending} data-testid="apply-submit" className="self-start">
            Submit application
          </Button>
          <p className="max-w-[44ch] text-sm text-ink-soft">
            You will get no password here. If you are approved, provisioning creates the workspace
            and a separate invitation seats its first operator.
          </p>
        </div>
      </form>
    </div>
  );
}
