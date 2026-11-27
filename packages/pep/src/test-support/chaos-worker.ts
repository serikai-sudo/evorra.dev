import { MessagePort, workerData } from "node:worker_threads";

import { z } from "zod";

import {
  type ControlMessage,
  inboundSchema,
  isSharedSignal,
  notify,
  type ReplyMessage,
  SIGNAL,
} from "../protocol";

/**
 * Test-only worker: speaks the protocol of the real worker but misbehaves on command. The
 * command is the tool id of the request (`request.resource.id`); the bundle schema text selects
 * startup behaviour. It never loads Cedar.
 */

const workerDataSchema = z.object({
  rpc: z.custom<MessagePort>((value) => value instanceof MessagePort),
  control: z.custom<MessagePort>((value) => value instanceof MessagePort),
  signal: z.custom<Int32Array>(isSharedSignal),
  bundle: z.object({ schema: z.string() }),
});

const ALLOW = { decision: "allow", reasons: ["chaos"], errors: [] } as const;
const POISONED_DENY = {
  decision: "deny",
  reasons: [],
  errors: [
    {
      code: "engine_error",
      severity: "error",
      message:
        "authorization engine is unavailable: the backend trapped earlier in this process; restart required",
    },
  ],
} as const;

function commandOf(raw: unknown): { readonly seq: number; readonly command: string } | undefined {
  const parsed = inboundSchema.safeParse(raw);
  if (!parsed.success) {
    return undefined;
  }
  if (parsed.data.type === "validate") {
    const bundle: unknown = parsed.data.bundle;
    const schema: unknown =
      typeof bundle === "object" && bundle !== null ? Reflect.get(bundle, "schema") : undefined;
    return {
      seq: parsed.data.seq,
      command: `validate:${typeof schema === "string" ? schema : ""}`,
    };
  }
  const request: unknown = parsed.data.request;
  const resource: unknown =
    typeof request === "object" && request !== null ? Reflect.get(request, "resource") : undefined;
  const id: unknown =
    typeof resource === "object" && resource !== null ? Reflect.get(resource, "id") : undefined;
  return { seq: parsed.data.seq, command: typeof id === "string" ? id : "allow" };
}

function main(): void {
  const raw: unknown = workerData;
  const data = workerDataSchema.safeParse(raw);
  if (!data.success) {
    process.exit(1);
  }
  const { rpc, control, signal, bundle } = data.data;
  process.on("exit", () => {
    notify(signal, SIGNAL.exited);
  });
  const send = (reply: unknown): void => {
    rpc.postMessage(reply);
    notify(signal, SIGNAL.replied);
  };

  if (bundle.schema === "init-fail") {
    const failed: ControlMessage = { type: "init_failed", reason: "engine_load_failed" };
    control.postMessage(failed);
    return;
  }
  if (bundle.schema === "init-hang") {
    setInterval(() => undefined, 60_000);
    return;
  }
  if (bundle.schema === "init-crash") {
    process.exit(3);
  }

  rpc.on("message", (incoming: unknown) => {
    const call = commandOf(incoming);
    if (call === undefined) {
      send({ type: "decision", seq: -1, decision: ALLOW, poisoned: false });
      return;
    }
    const { seq, command } = call;
    const decision = (value: ReplyMessage["type"] extends "decision" ? never : unknown): void => {
      send({ type: "decision", seq, decision: value, poisoned: false });
    };
    if (command.startsWith("validate:")) {
      // `contradiction`: a well-formed answer policy-engine can never give (valid with errors).
      const errors = command === "validate:contradiction" ? [POISONED_DENY.errors[0]] : [];
      send({
        type: "validation",
        seq,
        result: { valid: true, errors, warnings: [] },
        poisoned: false,
      });
      return;
    }
    if (command === "allow-no-reasons") {
      decision({ decision: "allow", reasons: [], errors: [] });
      return;
    }
    if (command === "allow-with-errors") {
      decision({ decision: "allow", reasons: ["chaos"], errors: POISONED_DENY.errors });
      return;
    }
    if (command === "allow-foreign-reason") {
      decision({ decision: "allow", reasons: ["not-in-bundle"], errors: [] });
      return;
    }
    if (command === "hang") {
      return;
    }
    if (command === "crash") {
      process.exit(2);
    }
    if (command === "throw-uncaught") {
      setImmediate(() => {
        throw new Error("chaos: uncaught");
      });
      return;
    }
    if (command === "garbage") {
      decision({ decision: "maybe" });
      return;
    }
    if (command === "garbage-seq") {
      send({ type: "decision", seq: seq + 1_000_000, decision: ALLOW, poisoned: false });
      return;
    }
    if (command === "poison") {
      send({ type: "decision", seq, decision: POISONED_DENY, poisoned: true });
      return;
    }
    if (command === "poison-allow") {
      send({ type: "decision", seq, decision: ALLOW, poisoned: true });
      return;
    }
    if (command === "allow-then-exit") {
      decision(ALLOW);
      setImmediate(() => {
        process.exit(4);
      });
      return;
    }
    if (command.startsWith("slow:")) {
      const ms = Number(command.slice("slow:".length));
      setTimeout(() => {
        decision(ALLOW);
      }, ms);
      return;
    }
    decision(ALLOW);
  });

  const ready: ControlMessage = {
    type: "ready",
    info: { backend: "cedar", backendVersion: "chaos", languageVersion: "chaos" },
    validation: { valid: true, errors: [], warnings: [] },
  };
  control.postMessage(ready);
}

main();
