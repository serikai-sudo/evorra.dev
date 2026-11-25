import type { Metadata } from "next";
import type { JSX, ReactNode } from "react";

import "./globals.css";

export const metadata: Metadata = {
  title: { default: "evorra", template: "%s — evorra" },
  description: "Self-hosted policy-to-MCP security platform",
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return (
    <html lang="en">
      <body className="flex min-h-screen flex-col bg-beige-page font-sans text-ink-900 antialiased">
        {children}
      </body>
    </html>
  );
}
