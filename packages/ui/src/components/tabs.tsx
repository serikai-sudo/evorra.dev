"use client";

import { useRef, type KeyboardEvent, type ReactNode } from "react";

import { cn, focusRing } from "../lib/utils";

/**
 * A tab list with roving focus: one tab stop, arrow keys move the selection and the focus
 * together, Home and End jump to the ends. The panels are the caller's; `TabPanel` wires the
 * `aria-controls` / `aria-labelledby` pair for them.
 */

export type TabItem<K extends string> = {
  readonly key: K;
  readonly label: string;
  readonly disabled?: boolean;
};

export type TabNavigationKey = "ArrowLeft" | "ArrowRight" | "Home" | "End";

export function isTabNavigationKey(key: string): key is TabNavigationKey {
  return key === "ArrowLeft" || key === "ArrowRight" || key === "Home" || key === "End";
}

/** The key the selection moves to; wraps at both ends. `keys` are the enabled tabs in order. */
export function nextTabKey<K extends string>(
  keys: readonly K[],
  current: K,
  key: TabNavigationKey,
): K {
  const first = keys[0];
  if (first === undefined) {
    return current;
  }
  const last = keys[keys.length - 1] ?? first;
  const index = keys.indexOf(current);
  switch (key) {
    case "Home":
      return first;
    case "End":
      return last;
    case "ArrowLeft":
      return index <= 0 ? last : (keys[index - 1] ?? first);
    case "ArrowRight":
      return index < 0 || index >= keys.length - 1 ? first : (keys[index + 1] ?? first);
  }
}

export function tabIds(
  tabsId: string,
  key: string,
): { readonly tab: string; readonly panel: string } {
  return { tab: `${tabsId}-tab-${key}`, panel: `${tabsId}-panel-${key}` };
}

export function Tabs<K extends string>({
  id,
  label,
  items,
  value,
  onChange,
  size = "md",
  className,
}: {
  /** The base of every tab and panel id; stable across renders. */
  readonly id: string;
  /** The accessible name of the list. */
  readonly label: string;
  readonly items: readonly TabItem<K>[];
  readonly value: K;
  readonly onChange: (key: K) => void;
  readonly size?: "sm" | "md";
  readonly className?: string;
}): ReactNode {
  const buttons = useRef(new Map<K, HTMLButtonElement>());
  const enabled = items.filter((item) => item.disabled !== true).map((item) => item.key);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>): void => {
    if (!isTabNavigationKey(event.key)) {
      return;
    }
    event.preventDefault();
    const next = nextTabKey(enabled, value, event.key);
    onChange(next);
    buttons.current.get(next)?.focus();
  };

  return (
    <div
      role="tablist"
      aria-label={label}
      onKeyDown={onKeyDown}
      className={cn(
        "inline-flex gap-1 rounded-lg border border-line bg-surface p-[3px]",
        className,
      )}
    >
      {items.map((item) => {
        const selected = item.key === value;
        const ids = tabIds(id, item.key);
        return (
          <button
            key={item.key}
            type="button"
            role="tab"
            id={ids.tab}
            aria-selected={selected}
            aria-controls={ids.panel}
            tabIndex={selected ? 0 : -1}
            disabled={item.disabled}
            ref={(element) => {
              if (element === null) {
                buttons.current.delete(item.key);
              } else {
                buttons.current.set(item.key, element);
              }
            }}
            onClick={() => {
              onChange(item.key);
            }}
            className={cn(
              "cursor-pointer rounded-md font-medium whitespace-nowrap",
              focusRing,
              "disabled:cursor-default disabled:opacity-50",
              size === "sm" ? "px-3 py-1 text-sm" : "px-3.5 py-1.5 text-body",
              selected
                ? "bg-accent text-accent-fg"
                : "text-ink-muted hover:bg-surface-2 hover:text-ink-strong",
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel({
  tabsId,
  tabKey,
  active,
  className,
  children,
}: {
  readonly tabsId: string;
  readonly tabKey: string;
  readonly active: boolean;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  const ids = tabIds(tabsId, tabKey);
  return (
    <div
      role="tabpanel"
      id={ids.panel}
      aria-labelledby={ids.tab}
      hidden={!active}
      tabIndex={0}
      className={cn(focusRing, "rounded-lg", className)}
    >
      {children}
    </div>
  );
}
