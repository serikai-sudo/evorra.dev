import { MessagePort, workerData } from "node:worker_threads";

import { createPolicyEngine, type PolicyEngine } from "@mcpshield/policy-engine";
import { z } from "zod";

import {
  type ControlMessage,
  isSharedSignal,
  notify,
  SIGNAL,
  validationBundleSchema,
} from "./protocol";
import { handleInbound } from "./worker-logic";

/**
 * Worker entry (bundled to dist/worker.mjs). Hosts the real policy-engine over Cedar WASM.
 * Startup: load Cedar, validate the init bundle, report `ready` on the control port. Then every
 * message on the rpc port is answered on the same port and the shared signal wakes the main
 * thread, which is blocked in Atomics.wait. The exit hook marks the signal `exited`, so a crash
 * mid-decision is seen by the main thread at once instead of at the deadline.
 */

const workerDataSchema = z.object({
  rpc: z.custom<MessagePort>((value) => value instanceof MessagePort),
  control: z.custom<MessagePort>((value) => value instanceof MessagePort),
  signal: z.custom<Int32Array>(isSharedSignal),
  bundle: validationBundleSchema,
});

function serve(engine: PolicyEngine, data: z.output<typeof workerDataSchema>): void {
  data.rpc.on("message", (raw: unknown) => {
    const reply = handleInbound(engine, data.bundle, raw);
    data.rpc.postMessage(reply);
    notify(data.signal, SIGNAL.replied);
  });
}

async function main(): Promise<void> {
  const raw: unknown = workerData;
  const data = workerDataSchema.safeParse(raw);
  if (!data.success) {
    // Without a trusted control port there is nobody to tell; the main thread sees the exit.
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
