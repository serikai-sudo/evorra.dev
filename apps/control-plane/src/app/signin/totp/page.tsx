import type { Metadata } from "next";
import type { JSX } from "react";

import { TotpForm } from "@/components/sign-in-form";

export const metadata: Metadata = { title: "Two-factor" };

/** Reads `MCPSHIELD_ADMIN_CONTACT` from the running server, so it cannot be prerendered. */
export const dynamic = "force-dynamic";

export default function TotpPage(): JSX.Element {
  const contact = process.env["MCPSHIELD_ADMIN_CONTACT"];
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Second factor</h1>
      <p className="mt-2 mb-7 text-body text-ink-muted">
        Open your authenticator and enter the current code for this account.
      </p>
      <TotpForm />
      {contact === undefined || contact === "" ? null : (
        <p className="mt-6 text-sm text-ink-muted">
          Lost your device?{" "}
          <a className="font-medium text-accent hover:underline" href={`mailto:${contact}`}>
            Ask an administrator
          </a>
        </p>
      )}
    </>
  );
}
