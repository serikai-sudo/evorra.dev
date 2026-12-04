/**
 * One value per process for state that must outlive a module instance.
 *
 * A `let` at module level is one value per *module instance*, and in a production Next build that
 * is not one per process: webpack compiles a module once per layer it is reached from — the React
 * Server Components render, a Server Action called from a client component, the server-side render
 * of client components — and each copy has its own module scope. A run started by an action was
 * therefore invisible to the page that read the same module's snapshot, and a singleton built by
 * the action was a second composition beside the page's. `globalThis` is one object per process,
 * and a `Symbol.for` key is one symbol per process, so every copy of a module reads the same bag.
 *
 * Only for state that is meant to be process-wide (the live composition, the last attack run, the
 * last passport); never for a request's data. Tests get a fresh bag per file because the runner
 * isolates each file in its own process.
 */
export function processState<T extends object>(key: string, initial: () => T): T {
  const bag = globalThis as unknown as Record<symbol, T | undefined>;
  const symbol = Symbol.for(`evorra.control-plane.${key}`);
  const existing = bag[symbol];
  if (existing !== undefined) {
    return existing;
  }
  const created = initial();
  bag[symbol] = created;
  return created;
}
