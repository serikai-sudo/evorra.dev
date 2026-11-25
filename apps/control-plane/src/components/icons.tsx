import type { JSX, ReactNode } from "react";

/**
 * Inline SVG icons, paths copied from the approved design artboards (no icon library).
 * Stroke colour is `currentColor`: set it with a `text-*` class.
 */

export type IconProps = { readonly size?: number; readonly className?: string };

type SvgProps = IconProps & {
  readonly strokeWidth: number;
  /** The design's action icons set only `stroke-linecap`; outline icons also round the joins. */
  readonly miterJoins?: true;
  readonly defaultSize: number;
  readonly children: ReactNode;
};

function Svg({
  size,
  defaultSize,
  strokeWidth,
  miterJoins,
  className,
  children,
}: SvgProps): JSX.Element {
  const side = size ?? defaultSize;
  return (
    <svg
      aria-hidden="true"
      width={side}
      height={side}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin={miterJoins ? "miter" : "round"}
      className={className}
    >
      {children}
    </svg>
  );
}

// --- Actions ---------------------------------------------------------------------------------

export function IconPlus(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={14} strokeWidth={2}>
      <path d="M12 5v14M5 12h14" />
    </Svg>
  );
}

export function IconArrowRight(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={14} strokeWidth={2}>
      <path d="M5 12h14M12 5l7 7-7 7" />
    </Svg>
  );
}

export function IconBuild(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={14} strokeWidth={2}>
      <path d="M9 2v6M15 2v6M9 22v-6M15 22v-6M2 9h6M22 9h-6M2 15h6M22 15h-6" />
    </Svg>
  );
}

export function IconDownload(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={14} strokeWidth={2}>
      <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3" />
    </Svg>
  );
}

export function IconCheck(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={18} strokeWidth={2}>
      <path d="M20 6L9 17l-5-5" />
    </Svg>
  );
}

// --- Policy status ----------------------------------------------------------------------------

export function IconDiamonds(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={26} strokeWidth={1.6}>
      <path d="M12 2l3 3-3 3-3-3zM12 22l3-3-3-3-3 3zM2 12l3-3 3 3-3 3zM22 12l-3-3-3 3 3 3z" />
    </Svg>
  );
}

export function IconCheckCircle(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={26} strokeWidth={1.6}>
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12l3 3 5-6" />
    </Svg>
  );
}

export function IconAlertCircle(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={26} strokeWidth={1.6}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 8v5M12 16.5v0.5" />
    </Svg>
  );
}

export function IconWarning(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={26} strokeWidth={1.6}>
      <path d="M12 3L2 21h20L12 3zM12 10v5M12 17.5v0.5" />
    </Svg>
  );
}

// --- Evidence files ---------------------------------------------------------------------------

export function IconFileText(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8l-6-6zM14 2v6h6M9 13h6M9 17h6" />
    </Svg>
  );
}

export function IconFileCheck(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8l-6-6zM14 2v6h6" />
      <path d="M8 13l2 2 4-4" />
    </Svg>
  );
}

export function IconFileDown(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8l-6-6zM14 2v6h6M12 18v-6M9 15l3 3 3-3" />
    </Svg>
  );
}

export function IconLock(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <rect x="3" y="11" width="18" height="11" rx="2" />
      <path d="M7 11V7a5 5 0 0110 0v4" />
    </Svg>
  );
}

export function IconShield(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M9 12l2 2 4-4" />
    </Svg>
  );
}

export function IconTerminal(props: IconProps): JSX.Element {
  return (
    <Svg {...props} defaultSize={20} strokeWidth={1.6}>
      <path d="M4 17l6-6-6-6M12 19h8" />
    </Svg>
  );
}
