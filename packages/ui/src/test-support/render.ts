import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";

/**
 * The markup a primitive produces, as the server would send it. Enough to pin roles, ids,
 * attributes and classes without a DOM; behaviour that needs events is tested through its pure
 * helpers (`nextTabKey`) and end to end.
 */
export function render(node: ReactNode): string {
  return renderToStaticMarkup(node);
}

/** The value of one attribute on the first element that carries it. */
export function attribute(markup: string, name: string): string | undefined {
  const match = new RegExp(`\\s${name}="([^"]*)"`, "u").exec(markup);
  return match?.[1];
}

/** Every value an attribute takes across the markup, in document order. */
export function attributes(markup: string, name: string): readonly string[] {
  return [...markup.matchAll(new RegExp(`\\s${name}="([^"]*)"`, "gu"))].flatMap((match) =>
    match[1] === undefined ? [] : [match[1]],
  );
}
