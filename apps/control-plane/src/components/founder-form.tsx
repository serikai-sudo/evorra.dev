"use client";

import type { JSX } from "react";

import { seatFounderAction } from "@/app/apply/status/[token]/actions";
import { EnrolmentForm, type EnrolmentSeed } from "@/components/claim-form";
import {
  FOUNDER_FOOTER,
  FOUNDER_IDLE,
  FOUNDER_PENDING,
  FOUNDER_SUBMIT,
  founderProblem,
} from "@/lib/founder-seat-view";

/**
 * The founder seat's three steps: the invitation claim's form, bound to the status token instead of
 * an invitation token, with the founder's own action and words.
 */
export function FounderForm({
  token,
  seed,
}: {
  readonly token: string;
  readonly seed: EnrolmentSeed;
}): JSX.Element {
  return (
    <EnrolmentForm
      action={seatFounderAction}
      idle={FOUNDER_IDLE}
      problemOf={founderProblem}
      hidden={{ token }}
      seed={seed}
      submitLabel={FOUNDER_SUBMIT}
      pendingLabel={FOUNDER_PENDING}
      footer={FOUNDER_FOOTER}
      stepLevel={3}
    />
  );
}
