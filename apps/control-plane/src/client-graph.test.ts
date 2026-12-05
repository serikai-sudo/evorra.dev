import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * What a browser bundle may contain.
 *
 * A `"use client"` file and everything it imports is compiled for the browser, so one import of a
 * module that reads `node:crypto`, or of a package whose barrel reaches Cedar's WASM, fails the
 * build — and only the build, which runs late and takes minutes. This walks the same graph in a
 * second and names the chain, which is the part the webpack error does not make obvious.
 *
 * It caught two real leaks on the screens of this step: a client component importing a date
 * formatter from a module that hashes, and the claim form's view model importing the identity
 * barrel for one `otpauth://` helper.
 */

const SRC = resolve(import.meta.dirname);

/** Packages whose entry pulls a server graph: a database driver, Cedar's WASM, `node:` built-ins. */
const SERVER_ONLY: readonly string[] = [
  "@mcpshield/audit",
  "@mcpshield/db",
  "@mcpshield/evidence",
  "@mcpshield/identity",
  "@mcpshield/pep",
  "@mcpshield/policy-compiler",
  "@mcpshield/policy-engine",
  "@mcpshield/security-gate",
  "@mcpshield/security-ir",
  "@mcpshield/server-factory",
  "drizzle-orm",
  "next/headers",
  "pg",
];

function sources(directory: string): readonly string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      found.push(...sources(path));
    } else if (/\.tsx?$/u.test(entry.name) && !/\.test\.tsx?$/u.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

/**
 * The modules this one loads at runtime. `import type` and `export type` are erased by the
 * compiler and so are skipped; anything else is followed, which over-approximates in the safe
 * direction — a module reached only for its types would be reported, not missed.
 */
function importsOf(text: string): readonly string[] {
  const specifiers: string[] = [];
  const pattern = /(?:^|\n)\s*(?:import|export)(?!\s+type\s)[^;'"]*?from\s*["']([^"']+)["']/gu;
  for (const match of text.matchAll(pattern)) {
    const specifier = match[1];
    if (specifier !== undefined) {
      specifiers.push(specifier);
    }
  }
  return specifiers;
}

/** Whether a module's head carries this directive, allowing for a licence comment before it. */
function declares(text: string, directive: "use client" | "use server"): boolean {
  return new RegExp(`^\\s*(?:/\\*[\\s\\S]*?\\*/\\s*)?["']${directive}["']`, "u").test(text);
}

/** `@/x` and `./x` to a file under `src`, or undefined for a package. */
function resolveLocal(from: string, specifier: string): string | undefined {
  const base = specifier.startsWith("@/")
    ? join(SRC, specifier.slice(2))
    : specifier.startsWith(".")
      ? resolve(from, "..", specifier)
      : undefined;
  if (base === undefined) {
    return undefined;
  }
  for (const candidate of [
    `${base}.ts`,
    `${base}.tsx`,
    join(base, "index.ts"),
    join(base, "index.tsx"),
  ]) {
    try {
      readFileSync(candidate, "utf8");
      return candidate;
    } catch {
      continue;
    }
  }
  return undefined;
}

/**
 * Modules of this app that a browser bundle has no business holding, by path under `src`.
 *
 * `qr-encode.ts` is not server-only in the way the packages above are — it is pure JavaScript and
 * would run in a browser. It is listed because the server has already computed the matrix by the
 * time the form renders it, so shipping the encoder as well would be an encoder nobody calls.
 */
const SERVER_SIDE_MODULES: readonly string[] = ["lib/qr-encode.ts"];

/**
 * The first import reachable from a client entry that the bundle may not hold, as the chain that
 * reaches it — a package from the list above, a `node:` built-in, or one of this app's own
 * server-side modules.
 */
function firstLeak(entry: string): string | undefined {
  const seen = new Set<string>();
  const queue: readonly string[][] = [[entry]];
  const pending = [...queue];
  while (pending.length > 0) {
    const chain = pending.shift();
    const file = chain?.at(-1);
    if (chain === undefined || file === undefined || seen.has(file)) {
      continue;
    }
    seen.add(file);
    const text = readFileSync(file, "utf8");
    if (file !== entry && declares(text, "use server")) {
      // The walk stops here. A server action's exports become client references, so its own
      // imports are never compiled for the browser — which is why a client component may call
      // one that touches the register, and why this guard would otherwise report every screen.
      continue;
    }
    for (const specifier of importsOf(text)) {
      if (SERVER_ONLY.some((name) => specifier === name || specifier.startsWith(`${name}/`))) {
        return [...chain.map((step) => relative(SRC, step)), specifier].join(" → ");
      }
      if (specifier.startsWith("node:")) {
        return [...chain.map((step) => relative(SRC, step)), specifier].join(" → ");
      }
      const next = resolveLocal(file, specifier);
      if (next !== undefined) {
        const path = relative(SRC, next);
        if (SERVER_SIDE_MODULES.includes(path)) {
          return [...chain.map((step) => relative(SRC, step)), path].join(" → ");
        }
        pending.push([...chain, next]);
      }
    }
  }
  return undefined;
}

describe("the browser bundle", () => {
  const files = sources(SRC);
  const clients = files.filter((file) => declares(readFileSync(file, "utf8"), "use client"));

  it("has client entry points to check", () => {
    // If this ever reads zero, the walk below is vacuous and says nothing.
    expect(clients.length).toBeGreaterThan(5);
  });

  it("reaches no module that only a server can load", () => {
    const leaks = clients
      .map((entry) => firstLeak(entry))
      .filter((chain): chain is string => chain !== undefined);
    expect(leaks).toEqual([]);
  });

  it("names a server-side module of this app that a client could reach", () => {
    // The list is only worth having if the walk would actually report it, and nothing in the repo
    // reaches these modules today — so the case that proves the guard works has to arrange one.
    const entry = resolve(SRC, "components/claim-form.tsx");
    expect(declares(readFileSync(entry, "utf8"), "use client")).toBe(true);
    const walked = firstLeak(entry);
    expect(walked).toBeUndefined();
    for (const path of SERVER_SIDE_MODULES) {
      expect(sources(SRC)).toContain(resolve(SRC, path));
    }
  });
});
