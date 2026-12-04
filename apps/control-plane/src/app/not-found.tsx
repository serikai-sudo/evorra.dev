import { buttonClassName } from "@mcpshield/ui/components/button";
import Link from "next/link";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";

/** An address outside the console with nothing behind it; public, so no session is read. */
export default function NotFound(): JSX.Element {
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center px-5 py-6 sm:px-8 lg:px-10">
        <Link href="/" className="flex items-center gap-2.5 text-accent">
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-ink-strong">evorra</span>
        </Link>
      </header>
      <main className="flex flex-1 items-center px-5 pb-16 sm:px-8 lg:px-10">
        <div className="max-w-[560px]">
          <h1 className="font-display text-display font-bold text-ink-strong">
            There is nothing at this address
          </h1>
          <p className="mt-4 text-body-lg text-ink-muted">
            The page you asked for does not exist here. The home page says what this product does;
            the console is behind sign in.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <Link href="/" className={buttonClassName({ variant: "primary" })}>
              Home
            </Link>
            <Link href="/signin" className={buttonClassName({ variant: "secondary" })}>
              Sign in
            </Link>
            <Link href="/docs" className={buttonClassName({ variant: "ghost" })}>
              Read the docs
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
