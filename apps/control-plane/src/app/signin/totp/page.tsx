import { Card } from "@mcpshield/ui/components/card";
import type { Metadata } from "next";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";
import { TotpForm } from "@/components/sign-in-form";

export const metadata: Metadata = { title: "Two-factor" };

/** Reads `MCPSHIELD_ADMIN_CONTACT` from the running server, so it cannot be prerendered. */
export const dynamic = "force-dynamic";

export default function TotpPage(): JSX.Element {
  const contact = process.env["MCPSHIELD_ADMIN_CONTACT"];
  return (
    <main className="flex min-h-screen items-center justify-center px-6 py-14">
      <div className="w-full max-w-[400px]">
        <div className="mb-7 flex items-center gap-2.5 text-accent">
          <BrandMark size={22} />
          <span className="font-display text-[18px] font-bold tracking-[-0.02em] text-ink-strong">
            evorra
          </span>
        </div>
        <Card>
          <h1 className="font-display text-[22px] leading-tight font-bold text-ink-strong">
            Second factor
          </h1>
          <p className="mt-2 mb-6 text-[14px] text-ink-muted">
            Open your authenticator and enter the current code for this account.
          </p>
          <TotpForm />
        </Card>
        {contact === undefined || contact === "" ? null : (
          <p className="mt-5 text-center text-[13px] text-ink-soft">
            Lost your device?{" "}
            <a className="text-accent" href={`mailto:${contact}`}>
              Ask an administrator
            </a>
          </p>
        )}
      </div>
    </main>
  );
}
