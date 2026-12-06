import { Alert } from "@mcpshield/ui/components/alert";
import { Button, buttonClassName } from "@mcpshield/ui/components/button";
import { Field, Input } from "@mcpshield/ui/components/field";
import type { Metadata } from "next";
import Link from "next/link";

import { configuredReviewer, readOrganizationApplication } from "@/lib/organization-applications";

import { submitApplication } from "./actions";
import { applicationContext } from "./context";

export const metadata: Metadata = { title: "Organization verification" };
export const dynamic = "force-dynamic";

export default async function OrganizationPage({
  searchParams,
}: {
  readonly searchParams: Promise<{ result?: string; register?: string }>;
}) {
  const { actor, db, reviewers } = await applicationContext();
  const row = await readOrganizationApplication(db, actor);
  const { result, register } = await searchParams;
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Organization verification</h1>
      {result ? (
        <Alert className="mt-4" tone="err">
          {result === "invalid"
            ? "Check the registered name, two-letter country code and registration number."
            : "The application could not be submitted. Please try again."}
        </Alert>
      ) : null}
      {row?.status === "approved" && register !== "1" ? (
        <div className="mt-5 space-y-4">
          <Alert tone="success">{row.legalName} is verified. Your workspace is ready.</Alert>
          <Link className={buttonClassName({ block: true })} href="/signin/workspaces">
            Open workspace
          </Link>
          <Link
            href="/signin/organization?register=1"
            className="inline-block text-sm font-medium text-accent hover:underline"
          >
            Register another organization
          </Link>
        </div>
      ) : row?.status === "pending" ? (
        <div className="mt-5 space-y-4">
          <Alert tone="info">{row.legalName} is awaiting review.</Alert>
          <p className="text-body text-ink-muted">
            A reviewer will contact your organization to confirm your authority and your work email.
            Give them this code when they contact you.
          </p>
          <code className="block select-all break-all rounded-lg border border-line p-3 text-sm">
            {row.confirmation}
          </code>
        </div>
      ) : (
        <>
          {row?.status === "rejected" ? (
            <Alert className="mt-4" tone="err">
              Your application was declined. Check the registration details before submitting again.
            </Alert>
          ) : null}
          <p className="mt-2 mb-6 text-body text-ink-muted">
            Apply as the first administrator for your organization using your registered business
            details.
          </p>
          <form action={submitApplication} className="flex flex-col gap-4">
            <Field label="Registered organization name" required>
              {(control) => (
                <Input {...control} name="legalName" maxLength={200} autoComplete="organization" />
              )}
            </Field>
            <Field
              label="Country of registration"
              hint="Two-letter country code, for example KZ."
              required
            >
              {(control) => (
                <Input
                  {...control}
                  name="jurisdiction"
                  maxLength={2}
                  minLength={2}
                  pattern="[a-zA-Z]{2}"
                  autoComplete="country"
                />
              )}
            </Field>
            <Field label="Business registration number" required>
              {(control) => (
                <Input
                  {...control}
                  name="registrationNumber"
                  maxLength={80}
                  pattern="[A-Za-z0-9][A-Za-z0-9.\/\-]*"
                />
              )}
            </Field>
            <p className="break-all text-sm text-ink-muted">Applying as {actor}</p>
            <Button type="submit" block>
              Submit for verification
            </Button>
          </form>
        </>
      )}
      {configuredReviewer(actor, reviewers) ? (
        <Link
          href="/signin/organization/review"
          className="mt-5 inline-block text-sm font-medium text-accent hover:underline"
        >
          Review organization applications
        </Link>
      ) : null}
    </>
  );
}
