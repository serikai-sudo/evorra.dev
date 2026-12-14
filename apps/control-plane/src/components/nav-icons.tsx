import type { JSX, ReactNode } from "react";

/**
 * The nine navigation icons, drawn inline. No icon font and no icon package: an air-gapped
 * install cannot fetch one, and nine shapes are cheaper to keep here than a dependency.
 *
 * Stroke is `currentColor`, so an item takes the color of its own state.
 */

export type NavIconName =
  | "policies"
  | "servers"
  | "evidence"
  | "agents"
  | "governance"
  | "team"
  | "admissions"
  | "activity"
  | "docs";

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
  // Two people: who can sign in.
  team: (
    <>
      <circle cx="9" cy="8" r="3.2" />
      <path d="M3 19.5a6 6 0 0 1 12 0" />
      <path d="M16 5.5a3.2 3.2 0 0 1 0 6M17.5 19.5a6 6 0 0 0-2-4.4" />
    </>
  ),
  // A building with a door: a company asking to come in.
  admissions: (
    <>
      <path d="M4 20.5V7l8-3.5L20 7v13.5" />
      <path d="M2.5 20.5h19" />
      <path d="M10 20.5v-5h4v5M8 9.5h.01M12 9.5h.01M16 9.5h.01" />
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

/** The two states of the drawer toggle on a narrow screen: three lines, and a cross. */
export function MenuIcon({ open }: { readonly open: boolean }): JSX.Element {
  return (
    <svg
      aria-hidden="true"
      width={20}
      height={20}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
    >
      {open ? <path d="M6 6l12 12M18 6L6 18" /> : <path d="M4 7h16M4 12h16M4 17h16" />}
    </svg>
  );
}

export type BrandTone = "light" | "dark";

/** The two renderings of the bird, by the surface they sit on. Static files under `public/`. */
const BRAND_SRC: Readonly<Record<BrandTone, string>> = {
  light: "/bird-blue.png",
  dark: "/bird-white.png",
};

/** Width over height of each file, so `size` can be the height and the bird keeps its shape. */
const BRAND_ASPECT: Readonly<Record<BrandTone, number>> = {
  light: 798 / 660,
  dark: 798 / 660,
};

/**
 * The brand mark: the bird, as a bitmap. Blue on a light surface, white on a dark one (the cosmos
 * panel of the sign-in page). `alt=""` because the wordmark beside it carries the name; a reader
 * would otherwise hear it twice. The badge version of the same bird is the tab icon
 * (`src/app/icon.png`).
 *
 * A plain `<img>` and not `next/image`: the file is served as it is from `public/`, nothing is
 * optimised at build or at request time, and an air-gapped install has no image service to call.
 */
export function BrandMark({
  size = 22,
  tone = "light",
}: {
  readonly size?: number;
  readonly tone?: BrandTone;
}): JSX.Element {
  return (
    // eslint-disable-next-line @next/next/no-img-element -- a static file from /public; air-gapped, no optimizer
    <img
      src={BRAND_SRC[tone]}
      alt=""
      width={Math.round(size * BRAND_ASPECT[tone])}
      height={size}
      decoding="async"
      draggable={false}
      className="shrink-0 select-none"
    />
  );
}
