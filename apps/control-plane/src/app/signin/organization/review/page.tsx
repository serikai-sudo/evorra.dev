import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { Field, Input } from "@mcpshield/ui/components/field";
import type { Metadata } from "next";
import { notFound } from "next/navigation";

import { pendingOrganizationReviews } from "@/lib/organization-applications";

import { reviewApplication } from "../actions";
import { applicationContext } from "../context";

export const metadata: Metadata = { title: "Review organizations" };
export const dynamic = "force-dynamic";

export default async function ReviewPage({
  searchParams,
}: {
  readonly searchParams: Promise<{ result?: string }>;
}) {
  const { db, actor, reviewers } = await applicationContext();
  const rows = await pendingOrganizationReviews(db, actor, reviewers);
  if (rows === undefined) notFound();
  const { result } = await searchParams;
  const success = result === "approved" || result === "rejected";
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Review organizations</h1>
      {result ? (
        <Alert className="mt-4" tone={success ? "success" : "err"}>
          {success
            ? `Application ${result}.`
            : result === "invalid"
              ? "The confirmation code does not match this application."
              : result === "conflict"
                ? "A workspace already exists for these registered details."
                : "This application could not be reviewed."}
        </Alert>
      ) : null}
      {rows.length === 0 ? (
        <p className="mt-4 text-ink-muted">No applications awaiting review.</p>
      ) : (
        <p className="mt-2 mb-6 text-body text-ink-muted">
          Check the official registry. Use an independently sourced company contact to confirm the
          applicant’s authority, then obtain the confirmation code through their verified work
          mailbox.
        </p>
      )}
      {rows.map((row) => (
        <section key={row.id} className="space-y-3 border-t border-line py-5">
          <h2 className="break-words font-display text-h3 font-semibold text-ink-strong">
            {row.legalName}
          </h2>
          <p className="break-all text-sm text-ink-muted">
            {row.jurisdiction} · {row.registrationNumber}
            <br />
            {row.applicant}
          </p>
          {row.applicant === actor ? (
            <p className="text-sm text-ink-muted">Another reviewer must review your application.</p>
          ) : (
            <form action={reviewApplication.bind(null, row.id, "approve")} className="space-y-3">
              <Field label="Applicant confirmation code" required>
                {(control) => (
                  <Input {...control} name="confirmation" maxLength={36} autoComplete="off" />
                )}
              </Field>
              <div className="flex gap-2">
                <Button type="submit">Approve</Button>
                <Button
                  type="submit"
                  formAction={reviewApplication.bind(null, row.id, "reject")}
                  variant="secondary"
                  formNoValidate
                >
                  Decline
                </Button>
              </div>
            </form>
          )}
        </section>
      ))}
    </>
  );
}
