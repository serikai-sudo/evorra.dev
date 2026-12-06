import { AsyncLocalStorage } from "node:async_hooks";

import { processState } from "./process-state";

const context = processState("workspace-context", () => new AsyncLocalStorage<string>());

export function inWorkspace<T>(id: string, work: () => T): T {
  if (!id) throw new Error("workspace_access_required");
  return context.run(id, work);
}

export function currentWorkspace(): string {
  const id = context.getStore();
  if (!id) throw new Error("workspace_access_required");
  return id;
}

export function workspaceState<T extends object>(name: string, initial: () => T): T {
  const id = currentWorkspace();
  const entries = processState(`workspaces.${name}`, () => new Map<string, T>());
  const existing = entries.get(id);
  if (existing) return existing;
  const value = initial();
  entries.set(id, value);
  return value;
}
