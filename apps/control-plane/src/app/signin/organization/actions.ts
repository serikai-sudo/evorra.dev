"use server";

import { redirect } from "next/navigation";

import {
  reviewOrganizationApplication,
  submitOrganizationApplication,
} from "@/lib/organization-applications";

import { applicationContext } from "./context";

function field(form: FormData, key: string) {
  const value = form.get(key);
  return typeof value === "string" ? value : "";
}

export async function submitApplication(form: FormData) {
  const { db, actor } = await applicationContext();
  let result: string;
  try {
    result = await submitOrganizationApplication(db, actor, {
      legalName: field(form, "legalName"),
      jurisdiction: field(form, "jurisdiction"),
      registrationNumber: field(form, "registrationNumber"),
    });
  } catch {
    result = "unavailable";
  }
  redirect(
    result === "submitted" ? "/signin/organization" : `/signin/organization?result=${result}`,
  );
}

export async function reviewApplication(
  id: string,
  decision: "approve" | "reject",
  form: FormData,
) {
  const { db, actor, reviewers } = await applicationContext();
  let result: string;
  try {
    result = await reviewOrganizationApplication(
      db,
      actor,
      reviewers,
      id,
      decision,
      field(form, "confirmation"),
    );
  } catch {
    result = "unavailable";
  }
  redirect(`/signin/organization/review?result=${result}`);
}
