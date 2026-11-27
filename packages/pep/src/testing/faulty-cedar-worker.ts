import { MessagePort, workerData } from "node:worker_threads";

import { createPolicyEngine, type PolicyEngine } from "@mcpshield/policy-engine";
import { z } from "zod";

import {
  type ControlMessage,
  inboundSchema,
  isSharedSignal,
  notify,
  SIGNAL,
  validationBundleSchema,
} from "../protocol";
import { handleInbound } from "../worker-logic";

/**
 * Test-only worker: the real worker (real Cedar through policy-engine, the same protocol and
 * `handleInbound`) with a fault injected by the tool id of the request, before the decision:
 * `crash` exits the thread mid-decision, `hang` never answers, `throw-uncaught` throws outside
 * the handler. Every other tool is decided by Cedar as in production. It lets a composition test
 * crash a genuine Cedar worker under a real `tools/call`.
 */

const FAULTS: ReadonlySet<string> = new Set(["crash", "hang", "throw-uncaught"]);

const workerDataSchema = z.object({
  rpc: z.custom<MessagePort>((value) => value instanceof MessagePort),
  control: z.custom<MessagePort>((value) => value instanceof MessagePort),
  signal: z.custom<Int32Array>(isSharedSignal),
  bundle: validationBundleSchema,
});

function faultOf(raw: unknown): string | undefined {
  const parsed = inboundSchema.safeParse(raw);
  if (!parsed.success || parsed.data.type !== "authorize") {
    return undefined;
  }
  const request: unknown = parsed.data.request;
  const resource: unknown =
    typeof request === "object" && request !== null ? Reflect.get(request, "resource") : undefined;
  const id: unknown =
    typeof resource === "object" && resource !== null ? Reflect.get(resource, "id") : undefined;
  return typeof id === "string" && FAULTS.has(id) ? id : undefined;
}

function serve(engine: PolicyEngine, data: z.output<typeof workerDataSchema>): void {
  data.rpc.on("message", (raw: unknown) => {
    const fault = faultOf(raw);
    if (fault === "crash") {
      process.exit(2);
    }
    if (fault === "hang") {
      return;
    }
    if (fault === "throw-uncaught") {
      setImmediate(() => {
        throw new Error("faulty cedar worker: uncaught");
      });
      return;
    }
    const reply = handleInbound(engine, data.bundle, raw);
    data.rpc.postMessage(reply);
    notify(data.signal, SIGNAL.replied);
  });
}

async function main(): Promise<void> {
  const raw: unknown = workerData;
  const data = workerDataSchema.safeParse(raw);
  if (!data.success) {
    process.exit(1);
  }
  const { control, signal } = data.data;
  process.on("exit", () => {
    notify(signal, SIGNAL.exited);
  });
  let engine: PolicyEngine;
  try {
    engine = await createPolicyEngine();
  } catch {
    const failed: ControlMessage = { type: "init_failed", reason: "engine_load_failed" };
    control.postMessage(failed);
    return;
  }
  const ready: ControlMessage = {
    type: "ready",
    info: engine.info,
    validation: engine.validate(data.data.bundle),
  };
  serve(engine, data.data);
  control.postMessage(ready);
}

main().catch(() => {
  process.exit(1);
});
