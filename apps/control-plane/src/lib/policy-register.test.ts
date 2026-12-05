import type { PolicyVersionInput, PolicyVersionSealResult } from "@mcpshield/evidence";
import { describe, expect, it } from "vitest";

import {
  approvePolicyVersion,
  proposePolicyVersion,
  type ApproveInput,
  type ProposeInput,
} from "./policy-register";

/**
 * The writer against databases that answer the way a real one answers when it refuses.
 *
 * The write itself is proved on a real register in `propose.integration.test.ts`. What is pinned
 * here is the part no live database shows willingly: that every failure comes back as a code,
 * that an integrity violation is told apart from the register being down, and that a value from
 * the row never reaches the caller.
 */

const SECRET = "4111111111111111";

function input(overrides: Partial<ProposeInput> = {}): ProposeInput {
  return {
    requirementText: "Credit officers may read the dossier of clients in their own branch.",
    irHash: "a".repeat(32),
    bundleDigest: "b".repeat(64),
    authorSub: "aigerim@bank.example",
    ...overrides,
  };
}

/** Enough of the drizzle surface for the writer: it only ever opens a transaction. */
type FakeDatabase = Parameters<typeof proposePolicyVersion>[0];

/**
 * A database whose transaction rejects with exactly what is given, including things that are not
 * `Error`: a driver, a pool or a proxy can reject with anything, and the writer has to answer with
 * a code either way. Thrown inside a `then` rather than passed to `Promise.reject`, which only
 * takes an `Error`.
 */
function dbThatThrows(error: unknown): FakeDatabase {
  return {
    transaction: () =>
      Promise.resolve().then((): never => {
        throw error;
      }),
  } as unknown as FakeDatabase;
}

function sqlError(code: string): Error {
  const error = new Error("insert into policy_versions ... $1 $2");
  Object.defineProperty(error, "code", { value: code, enumerable: true });
  return error;
}

/** How drizzle presents a driver error: the SQL in the message, the driver error in `cause`. */
function wrapped(code: string): Error {
  return new Error(`Failed query: insert into policy_versions values ($1, '${SECRET}')`, {
    cause: sqlError(code),
  });
}

describe("input the register could not accept", () => {
  it("is refused before a transaction is opened", async () => {
    const touched = { opened: false };
    const db = {
      transaction: () => {
        touched.opened = true;
        return Promise.resolve(1);
      },
    } as unknown as FakeDatabase;

    for (const bad of [
      input({ requirementText: "" }),
      input({ requirementText: "x".repeat(2_001) }),
      input({ irHash: "a".repeat(31) }),
      input({ irHash: `ir-${"a".repeat(32)}` }),
      input({ irHash: "A".repeat(32) }),
      input({ bundleDigest: "b".repeat(63) }),
      input({ bundleDigest: "b".repeat(65) }),
      input({ authorSub: "" }),
    ]) {
      expect(await proposePolicyVersion(db, bad)).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(touched.opened).toBe(false);
  });

  it("accepts the shortest and the longest rule the column allows", async () => {
    // Both reach the transaction, which is all this proves: the writer did not refuse them.
    for (const text of ["x", "x".repeat(2_000)]) {
      const result = await proposePolicyVersion(
        dbThatThrows(sqlError("57014")),
        input({ requirementText: text }),
      );
      expect(result).toEqual({ ok: false, code: "unavailable" });
    }
  });
});

describe("a database that refuses", () => {
  it("tells an integrity violation from the register being down", async () => {
    for (const [code, expected] of [
      // Foreign key: the author is not an operator of this deployment.
      ["23503", "rejected"],
      // CHECK: four eyes, a digest of the wrong shape, a text of the wrong length.
      ["23514", "rejected"],
      // Duplicate version number: another writer won the race.
      ["23505", "rejected"],
      ["23502", "rejected"],
      // Lock timeout, statement timeout, serialization failure, no connection.
      ["55P03", "unavailable"],
      ["57014", "unavailable"],
      ["40001", "unavailable"],
      ["08006", "unavailable"],
      ["42P01", "unavailable"],
    ] as const) {
      expect(await proposePolicyVersion(dbThatThrows(sqlError(code)), input()), code).toEqual({
        ok: false,
        code: expected,
      });
      // Same answer when the driver error arrives wrapped, which is how drizzle delivers it.
      expect(
        await proposePolicyVersion(dbThatThrows(wrapped(code)), input()),
        `wrapped ${code}`,
      ).toEqual({ ok: false, code: expected });
    }
  });

  it("answers unavailable for anything with no SQLSTATE at all", async () => {
    for (const error of [
      new Error("socket hang up"),
      new TypeError("bad"),
      "a string",
      undefined,
      null,
      { code: 23_503 },
      { cause: { cause: { cause: { cause: sqlError("23503") } } } },
    ]) {
      expect(
        await proposePolicyVersion(dbThatThrows(error), input()),
        JSON.stringify(error),
      ).toEqual({ ok: false, code: "unavailable" });
    }
  });

  it("answers exhausted when the register runs out of numbers a signature could carry", async () => {
    const db = {
      transaction: () => Promise.reject(new RangeError("version_overflow")),
    } as unknown as FakeDatabase;
    expect(await proposePolicyVersion(db, input())).toEqual({ ok: false, code: "exhausted" });
  });

  it("never throws, and never carries the row or the SQL in its answer", async () => {
    const result = await proposePolicyVersion(
      dbThatThrows(wrapped("23514")),
      input({ requirementText: `Allow ${SECRET} to read everything.` }),
    );
    const serialised = JSON.stringify(result);
    expect(serialised).not.toContain(SECRET);
    expect(serialised).not.toContain("policy_versions");
    expect(serialised).not.toContain("insert");
  });
});

/**
 * The approval: a read, a signature over what was read, and one guarded write.
 *
 * The real register proves the rest in `governance.integration.test.ts` — the trigger that makes
 * an approval final, the CHECK that refuses an author approving themselves, the four columns the
 * schema insists on moving together. What is pinned here is the writer's own reasoning: that it
 * refuses before it signs, that the instant in the signature is the instant in the column, and
 * that a race is decided by the database and not by the read.
 */

type Row = {
  readonly requirementText: string;
  readonly irHash: string;
  readonly bundleDigest: string;
  readonly authorSub: string;
  readonly approverSub: string | null;
};

const ROW: Row = {
  requirementText: "Credit officers may read the dossier of clients in their own branch.",
  irHash: "a".repeat(32),
  bundleDigest: "b".repeat(64),
  authorSub: "aigerim@bank.example",
  approverSub: null,
};

const APPROVER = "dauren@bank.example";
/** 64 bytes in the one base64 spelling the envelope's schema accepts. */
const SIGNATURE = "A".repeat(86) + "==";
const KEY_ID = "9f".repeat(16);

type Written = {
  readonly approverSub: unknown;
  readonly approvedAt: unknown;
  readonly signatureKeyId: unknown;
  readonly signatureValue: unknown;
};

type Recorder = {
  readonly sealed: PolicyVersionInput[];
  readonly writes: Written[];
  locked: boolean;
};

function sealOk(recorder: Recorder): ApproveInput["seal"] {
  return (input) => {
    recorder.sealed.push(input);
    return {
      ok: true,
      signed: {
        record: {
          version: "policy-version-v1",
          versionNumber: input.versionNumber,
          requirementHash: "c".repeat(64),
          irHash: input.irHash,
          bundleDigest: input.bundleDigest,
          authorSub: input.authorSub,
          approverSub: input.approverSub,
          approvedAt: input.approvedAt,
        },
        recordDigest: "d".repeat(64),
        signature: { algorithm: "ed25519", keyId: KEY_ID, value: SIGNATURE },
      },
    } satisfies PolicyVersionSealResult;
  };
}

/**
 * Enough of drizzle for this writer: a transaction holding the two reads and the update, which is
 * the shape the real one has. The first read is the version, under the row lock; the second is the
 * approver's own account. `locked` records that the first asked for the lock, because every answer
 * this writer gives about a race depends on it.
 *
 * `actor` is what the register says about the approver — an active one by default, since every
 * other case is about something else.
 */
function dbFor(
  row: Row | undefined,
  options: {
    readonly fail?: unknown;
    readonly actor?: { readonly active: boolean } | undefined;
  } = {},
): { readonly db: FakeDatabase; readonly recorder: Recorder } {
  const recorder: Recorder = { sealed: [], writes: [], locked: false };
  const actor = "actor" in options ? options.actor : { active: true };
  let reads = 0;
  const db = {
    transaction: (run: (tx: unknown) => Promise<unknown>) =>
      run({
        execute: () => Promise.resolve(undefined),
        select: () => {
          const read = (reads += 1);
          return {
            from: () => ({
              where: () => ({
                limit: () => {
                  const rows =
                    read === 1
                      ? row === undefined
                        ? []
                        : [row]
                      : actor === undefined
                        ? []
                        : [actor];
                  // Awaitable on its own, and chainable with `.for`, because only the first read
                  // takes the lock.
                  return Object.assign(Promise.resolve(rows), {
                    for: (strength: string) => {
                      recorder.locked = strength === "update";
                      return Promise.resolve(rows);
                    },
                  });
                },
              }),
            }),
          };
        },
        update: () => ({
          set: (values: Written) => {
            recorder.writes.push(values);
            return {
              where: () => {
                if (options.fail !== undefined) {
                  return Promise.resolve().then((): never => {
                    throw options.fail;
                  });
                }
                return Promise.resolve(undefined);
              },
            };
          },
        }),
      }),
  } as unknown as FakeDatabase;
  return { db, recorder };
}

function approval(overrides: Partial<ApproveInput> = {}): Omit<ApproveInput, "seal"> {
  return {
    versionNumber: 7,
    approverSub: APPROVER,
    now: () => Date.parse("2026-11-30T10:11:12.345Z"),
    ...overrides,
  };
}

describe("approving a version", () => {
  it("signs what the register holds and writes the four columns together", async () => {
    const { db, recorder } = dbFor(ROW);
    const result = await approvePolicyVersion(db, { ...approval(), seal: sealOk(recorder) });

    expect(result).toEqual({ ok: true, versionNumber: 7, irHash: ROW.irHash });
    // The signature covers the register's own text and digests, not anything the caller passed.
    expect(recorder.sealed).toEqual([
      {
        versionNumber: 7,
        requirementText: ROW.requirementText,
        irHash: ROW.irHash,
        bundleDigest: ROW.bundleDigest,
        authorSub: ROW.authorSub,
        approverSub: APPROVER,
        approvedAt: "2026-11-30T10:11:12.345Z",
      },
    ]);
    // And the instant in the signature is the instant in the column: a signature over a different
    // moment would be a signature over something the register does not say.
    expect(recorder.writes).toHaveLength(1);
    const written = recorder.writes[0];
    expect(written?.approverSub).toBe(APPROVER);
    expect((written?.approvedAt as Date).toISOString()).toBe("2026-11-30T10:11:12.345Z");
    expect(written?.signatureKeyId).toBe(KEY_ID);
    expect((written?.signatureValue as Uint8Array).byteLength).toBe(64);
  });

  it("refuses input the register could not accept, before it reads anything", async () => {
    const { db, recorder } = dbFor(ROW);
    for (const bad of [
      approval({ versionNumber: 0 }),
      approval({ versionNumber: -1 }),
      approval({ versionNumber: 1.5 }),
      approval({ versionNumber: Number.NaN }),
      approval({ versionNumber: Number.MAX_SAFE_INTEGER + 2 }),
      approval({ approverSub: "" }),
    ]) {
      expect(
        await approvePolicyVersion(db, { ...bad, seal: sealOk(recorder) }),
        String(bad.versionNumber),
      ).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(recorder.sealed).toEqual([]);
    expect(recorder.writes).toEqual([]);
  });

  it("tells a missing version from an approved one, and signs neither", async () => {
    const missing = dbFor(undefined);
    expect(
      await approvePolicyVersion(missing.db, { ...approval(), seal: sealOk(missing.recorder) }),
    ).toEqual({ ok: false, code: "not_found" });

    const done = dbFor({ ...ROW, approverSub: "someone.else@bank.example" });
    expect(
      await approvePolicyVersion(done.db, { ...approval(), seal: sealOk(done.recorder) }),
    ).toEqual({ ok: false, code: "already_approved" });

    for (const recorder of [missing.recorder, done.recorder]) {
      expect(recorder.sealed).toEqual([]);
      expect(recorder.writes).toEqual([]);
    }
  });

  it("refuses the author as their own approver, and signs nothing", async () => {
    const { db, recorder } = dbFor(ROW);
    const result = await approvePolicyVersion(db, {
      ...approval({ approverSub: ROW.authorSub }),
      seal: sealOk(recorder),
    });
    expect(result).toEqual({ ok: false, code: "self_approval" });
    // The database refuses it too. Refusing here is what lets the screen say which rule was
    // broken instead of showing a constraint violation.
    expect(recorder.sealed).toEqual([]);
    expect(recorder.writes).toEqual([]);
  });

  it("refuses an approver the register no longer lists as active, and signs nothing", async () => {
    // A session is a token that carries its roles for fifteen minutes without consulting the
    // register, so an operator deactivated a minute ago still holds one that says `operator`. An
    // approval is a signed statement that this person agreed; it must not name somebody the bank
    // has just withdrawn. A row that is simply absent is the same answer.
    for (const actor of [{ active: false }, undefined]) {
      const { db, recorder } = dbFor(ROW, { actor });
      expect(
        await approvePolicyVersion(db, { ...approval(), seal: sealOk(recorder) }),
        JSON.stringify(actor),
      ).toEqual({ ok: false, code: "approver_inactive" });
      expect(recorder.sealed).toEqual([]);
      expect(recorder.writes).toEqual([]);
    }
  });

  it("writes nothing when the signature cannot be produced", async () => {
    for (const seal of [
      (): PolicyVersionSealResult => ({ ok: false, code: "signing_failed" }),
      (): PolicyVersionSealResult => ({ ok: false, code: "self_approval" }),
    ]) {
      const { db, recorder } = dbFor(ROW);
      expect(await approvePolicyVersion(db, { ...approval(), seal })).toEqual({
        ok: false,
        code: "seal_refused",
      });
      expect(recorder.writes).toEqual([]);
    }
  });

  it("writes nothing when the sealed signature is not 64 decodable bytes", async () => {
    const { db, recorder } = dbFor(ROW);
    const seal: ApproveInput["seal"] = (input) => {
      const ok = sealOk(recorder)(input);
      if (!ok.ok) {
        throw new Error("unreachable");
      }
      return {
        ok: true,
        signed: { ...ok.signed, signature: { ...ok.signed.signature, value: "not base64" } },
      };
    };
    expect(await approvePolicyVersion(db, { ...approval(), seal })).toEqual({
      ok: false,
      code: "seal_refused",
    });
    expect(recorder.writes).toEqual([]);
  });

  it("reads the row under its lock, which is what settles a race", async () => {
    // Everything this writer says about two simultaneous approvals rests on the read taking the
    // row lock: the second operator waits there and reads the approval that landed, instead of
    // signing a second one and having the update trigger refuse it. The race itself is proved
    // against a real database in `governance.integration.test.ts`.
    const { db, recorder } = dbFor(ROW);
    await approvePolicyVersion(db, { ...approval(), seal: sealOk(recorder) });
    expect(recorder.locked).toBe(true);
  });

  it("refuses a clock that cannot name an instant", async () => {
    for (const now of [() => Number.NaN, () => -1, () => 0, () => Number.MAX_VALUE]) {
      const { db, recorder } = dbFor(ROW);
      expect(
        await approvePolicyVersion(db, { ...approval({ now }), seal: sealOk(recorder) }),
      ).toEqual({ ok: false, code: "unavailable" });
      expect(recorder.sealed).toEqual([]);
    }
  });

  it("tells an integrity violation from the register being down", async () => {
    for (const [code, expected] of [
      ["23503", "rejected"],
      ["23514", "rejected"],
      ["57014", "unavailable"],
      ["40001", "unavailable"],
      ["08006", "unavailable"],
    ] as const) {
      const { db, recorder } = dbFor(ROW, { fail: sqlError(code) });
      expect(
        await approvePolicyVersion(db, { ...approval(), seal: sealOk(recorder) }),
        code,
      ).toEqual({ ok: false, code: expected });
      const { db: wrappedDb, recorder: second } = dbFor(ROW, { fail: wrapped(code) });
      expect(
        await approvePolicyVersion(wrappedDb, { ...approval(), seal: sealOk(second) }),
        `wrapped ${code}`,
      ).toEqual({ ok: false, code: expected });
    }
  });

  it("never throws, and never carries the row, the SQL or the signature in its answer", async () => {
    const { db, recorder } = dbFor(
      { ...ROW, requirementText: `Allow ${SECRET} to read everything.` },
      { fail: wrapped("23514") },
    );
    const result = await approvePolicyVersion(db, { ...approval(), seal: sealOk(recorder) });
    const serialised = JSON.stringify(result);
    for (const literal of [SECRET, "policy_versions", "update", SIGNATURE, KEY_ID]) {
      expect(serialised, literal).not.toContain(literal);
    }
    // A reader that throws is not an approval either, and still not an exception.
    const hostile = {
      select: () => ({
        from: () => ({
          where: () => ({
            limit: () =>
              Promise.resolve([
                new Proxy(
                  {},
                  {
                    get: () => {
                      throw new Error("trap");
                    },
                  },
                ),
              ]),
          }),
        }),
      }),
    } as unknown as FakeDatabase;
    expect(await approvePolicyVersion(hostile, { ...approval(), seal: sealOk(recorder) })).toEqual({
      ok: false,
      code: "unavailable",
    });
  });
});
