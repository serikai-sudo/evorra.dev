import type { Metadata } from "next";
import type { JSX } from "react";

import { ApplyForm } from "@/components/apply-form";
import { ApplyPanel } from "@/components/apply-panel";
import { AuthFrame } from "@/components/auth-frame";

export const metadata: Metadata = { title: "Apply for a workspace" };

/**
 * The public door: a company asks to become a tenant. No session and no gate — the applicant has
 * no account here, which is the point — so everything this page is willing to do goes through the
 * action, which throttles it and writes through the narrowest role in the schema.
 *
 * Rendered per request, and with no `loading.tsx` or Suspense on this segment: a fallback would
 * stream a 200 before anything was decided, the trap `/claim` documents.
 */
export const dynamic = "force-dynamic";
// A submission runs the admissions pipeline before it answers, and the first one in a cold
// process loads the Cedar engine.
export const maxDuration = 60;

export default function ApplyPage(): JSX.Element {
  return (
    <AuthFrame width="form" panel={<ApplyPanel />}>
      <ApplyForm />
    </AuthFrame>
  );
}
