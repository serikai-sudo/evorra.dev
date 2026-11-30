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

export function IconCheck(props: IconProps): JSX.Element {
  return (
    <Svg {...props} miterJoins defaultSize={18} strokeWidth={2}>
      <path d="M20 6L9 17l-5-5" />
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
