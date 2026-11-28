import type { JSX, ReactNode } from "react";

/**
 * The seven navigation icons, drawn inline. No icon font and no icon package: an air-gapped
 * install cannot fetch one, and seven shapes are cheaper to keep here than a dependency.
 *
 * Stroke is `currentColor`, so an item takes the color of its own state.
 */

export type NavIconName =
  "policies" | "servers" | "evidence" | "agents" | "governance" | "activity" | "docs";

function Svg({ children }: { readonly children: ReactNode }): JSX.Element {
  return (
    <svg
      aria-hidden="true"
      width={18}
      height={18}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {children}
    </svg>
  );
}

const SHAPES: Readonly<Record<NavIconName, ReactNode>> = {
  // Shield: the rules that decide access.
  policies: <path d="M12 3 5 6v6c0 4 3 7.3 7 9 4-1.7 7-5 7-9V6l-7-3Z" />,
  // Two blocks: the generated servers.
  servers: (
    <>
      <rect x="3" y="4" width="18" height="7" rx="2" />
      <rect x="3" y="13" width="18" height="7" rx="2" />
      <path d="M7 7.5h.01M7 16.5h.01" />
    </>
  ),
  // A document with a tick: the passport a regulator checks.
  evidence: (
    <>
      <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z" />
      <path d="M14 3v5h5" />
      <path d="M9.5 14.5l1.8 1.8 3.4-3.6" />
    </>
  ),
  // A head with antenna: the agent.
  agents: (
    <>
      <rect x="4" y="8" width="16" height="11" rx="3" />
      <path d="M12 4.5V8M8.5 13h.01M15.5 13h.01M9.5 16h5" />
      <circle cx="12" cy="3.5" r="1" />
    </>
  ),
  // Columns: governance, the people and the approvals.
  governance: (
    <>
      <path d="M3 9.5 12 4l9 5.5" />
      <path d="M5 10v8M10 10v8M14 10v8M19 10v8" />
      <path d="M3 20.5h18" />
    </>
  ),
  // A pulse: what happened, in order.
  activity: <path d="M3 12h4l2.5-6 4 12 2.5-6h5" />,
  // An open book.
  docs: (
    <>
      <path d="M12 6.5C10.5 5 8.3 4.5 4 4.8v12.4c4.3-.3 6.5.2 8 1.8 1.5-1.6 3.7-2.1 8-1.8V4.8c-4.3-.3-6.5.2-8 1.7Z" />
      <path d="M12 6.5V19" />
    </>
  ),
};

export function NavIcon({ name }: { readonly name: NavIconName }): JSX.Element {
  return <Svg>{SHAPES[name]}</Svg>;
}

/** The mark in the sidebar header: a bird carrying a star, as the brand uses it. */
export function BrandMark({ size = 22 }: { readonly size?: number }): JSX.Element {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      stroke="none"
    >
      <path d="M2.6 18.4c2.6-3 5-5 7.3-6.2-2 .2-4 1-6 2.4 1.9-2.7 4-4.6 6.3-5.6-1.6-.2-3.2.2-4.8 1.2C7.2 7.6 9 5.9 11 4.6c.5 2.4 1.9 4.2 4 5.3.9.5 1.6 1.1 2.1 1.9.4-.5 1-.9 1.7-1.1l-.5-1.6 1.1 1.2 1.6-.5-1.1 1.2.9 1.4-1.5-.6-1.2 1.1.2-1.6c-.8.2-1.4.6-1.8 1.2-.8 1.3-2.2 2.3-4.2 3-2.3.8-5.3 1.7-9.7 2.9Z" />
    </svg>
  );
}
