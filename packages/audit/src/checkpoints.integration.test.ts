import {
  createHash,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";

import { auditEvents, createDatabase } from "@mcpshield/db";
import { asc, sql } from "drizzle-orm";
import { afterEach, beforeAll, describe, expect, it } from "vitest";

import {
  canonicalCheckpointRoot,
  createCheckpointWriter,
  readLatestSignedCheckpoint,
  type CheckpointSigner,
  type CheckpointVerifier,
  type SignedCheckpoint,
} from "./checkpoints";
import { createPostgresAuditSink } from "./postgres-sink";
import { sampleEvents } from "./test-chain";
import { createTestDatabase, type TestDatabase } from "./test-database";
import { verifyAuditChain } from "./verify";

/**
 * Requires a live Postgres (pnpm db:up && pnpm db:migrate); not part of the main gate.
 *
 * What is proven here is the point of domain 22: the three tamperings a bare hash chain cannot
 * detect — a truncated tail, an emptied table and a chain rebuilt by whoever holds the database —
 * all become visible once a signed checkpoint is supplied, because the attacker cannot forge the
 * operator's signature over a head that never existed.
 */

const databases: TestDatabase[] = [];

afterEach(async () => {
  await Promise.all(databases.splice(0).map((database) => database.dispose()));
});

type Keys = { readonly signer: CheckpointSigner; readonly verifier: CheckpointVerifier };

function keysOf(): Keys {
  const pair = generateKeyPairSync("ed25519");
  const spki = pair.publicKey.export({ format: "der", type: "spki" });
  const keyId = createHash("sha256").update(spki).digest("hex").slice(0, 32);
  return {
    signer: {
      algorithm: "ed25519",
      keyId,
      sign: (message) => new Uint8Array(nodeSign(null, message, pair.privateKey)),
    },
    verifier: {
      algorithm: "ed25519",
      keyId,
      verify: (message, signature) => nodeVerify(null, message, pair.publicKey, signature),
    },
  };
}

let keys: Keys;
let foreign: Keys;

beforeAll(() => {
  keys = keysOf();
  foreign = keysOf();
});

/** A fixed clock, so a writer's output is reproducible. */
function clockFrom(start: number): () => number {
  let now = start;
  return () => {
    now += 60_000;
    return now;
  };
}

const EPOCH = Date.parse("2026-11-27T09:00:00.000Z");

async function withEvents(label: string, count: number): Promise<TestDatabase> {
  const database = await createTestDatabase(label);
  databases.push(database);
  const sink = createPostgresAuditSink({ db: database.db });
  for (const event of sampleEvents(count)) {
    await sink.record(event);
  }
  return database;
}

function writerOn(
  database: TestDatabase,
  overrides: Record<string, unknown> = {},
): ReturnType<typeof createCheckpointWriter> {
  return createCheckpointWriter({
    db: database.db,
    signer: keys.signer,
    verifier: keys.verifier,
    policy: { minEventsBetween: 10, minIntervalMs: 1_000 },
    clock: clockFrom(EPOCH),
    ...overrides,
  });
}

/** The stored checkpoints, as a caller would have kept them in files. */
async function storedCheckpoints(database: TestDatabase): Promise<SignedCheckpoint[]> {
  const result = await database.run(
    "select sequence_number, encode(hash,'hex') as hash, recorded_at, signature_key_id, encode(signature_value,'base64') as sig from audit_checkpoints order by sequence_number",
  );
  return result.rows.map((row) => {
    const r = row as Record<string, unknown>;
    return {
      checkpoint: {
        version: "checkpoint-v1" as const,
        sequenceNumber: Number(r["sequence_number"]),
        hash: String(r["hash"]),
        recordedAt: new Date(String(r["recorded_at"])).toISOString(),
      },
      signature: {
        algorithm: "ed25519" as const,
        keyId: String(r["signature_key_id"]),
        value: Buffer.from(String(r["sig"]), "base64").toString("base64url"),
      },
    };
  });
}

describe("the checkpoint writer against a real chain", () => {
  it("writes a checkpoint of the head, and the chain verifies against it", async () => {
    const database = await withEvents("writes", 20);
    const writer = writerOn(database);
    const tick = await writer.tick();
    expect(tick).toMatchObject({ written: true });
    if (!tick.written) {
      throw new Error("expected a checkpoint");
    }
    expect(tick.checkpoint.sequenceNumber).toBe(20);
    const [stored] = await storedCheckpoints(database);
    if (stored === undefined) {
      throw new Error("no stored checkpoint");
    }
    expect(stored.checkpoint).toEqual(tick.checkpoint);
    // The signature verifies, and the chain agrees with the checkpoint: anchored and valid.
    expect(
      keys.verifier.verify(
        canonicalCheckpointRoot(stored.checkpoint),
        Buffer.from(stored.signature.value, "base64url"),
      ),
    ).toBe(true);
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [stored],
        checkpointVerifier: keys.verifier,
      }),
    ).toMatchObject({ valid: true, anchored: true, checked: 20 });
    await writer.close();
  });

  it("writes only when both conditions hold, and is byte-identical across runs", async () => {
    const database = await withEvents("policy", 25);
    // Not enough events yet for a 100-event policy.
    const strict = writerOn(database, { policy: { minEventsBetween: 100, minIntervalMs: 1_000 } });
    expect(await strict.tick()).toEqual({ written: false, reason: "not_due" });
    await strict.close();
    // Enough events: the first checkpoint lands, the second is not due (too few new events).
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    expect(await writer.tick()).toEqual({ written: false, reason: "not_due" });
    await writer.close();
    // A second database with the same events and the same fixed clock agrees on everything the
    // writer itself decides. It cannot agree on the chain hash: the event sink takes each event's
    // `recordedAt` from the database clock, so two databases holding the same logical events have
    // different hashes — which is exactly why a checkpoint is worth signing per deployment.
    const twin = await withEvents("policy_twin", 25);
    const twinWriter = writerOn(twin);
    expect(await twinWriter.tick()).toMatchObject({ written: true });
    await twinWriter.close();
    const [first] = await storedCheckpoints(database);
    const [second] = await storedCheckpoints(twin);
    if (first === undefined || second === undefined) {
      throw new Error("no checkpoint");
    }
    expect(first.checkpoint.recordedAt).toBe(second.checkpoint.recordedAt);
    expect(first.checkpoint.sequenceNumber).toBe(second.checkpoint.sequenceNumber);
    expect(first.signature.keyId).toBe(second.signature.keyId);
    expect(first.checkpoint.hash).not.toBe(second.checkpoint.hash);
    // The signature is a deterministic function of the checkpoint: re-signing reproduces it.
    for (const stored of [first, second]) {
      expect(
        Buffer.from(keys.signer.sign(canonicalCheckpointRoot(stored.checkpoint))).toString(
          "base64url",
        ),
      ).toBe(stored.signature.value);
    }
  });

  it("writes nothing on an empty chain and refuses to extend a foreign checkpoint", async () => {
    const empty = await createTestDatabase("empty");
    databases.push(empty);
    const writer = writerOn(empty);
    expect(await writer.tick()).toEqual({ written: false, reason: "empty_chain" });
    await writer.close();

    const database = await withEvents("foreign_latest", 20);
    // A signer paired with the wrong verifier writes nothing: storing a checkpoint this key cannot
    // verify would stall the writer on it for ever, and the append-only rule makes it undeletable.
    const mismatched = writerOn(database, { signer: foreign.signer });
    expect(await mismatched.tick()).toEqual({ written: false, reason: "signing_failed" });
    await mismatched.close();
    expect(await storedCheckpoints(database)).toEqual([]);
    // A genuinely foreign checkpoint — self-consistent, another operator's key — is stored, and
    // our writer refuses to build on it.
    const alien = writerOn(database, { signer: foreign.signer, verifier: foreign.verifier });
    expect(await alien.tick()).toMatchObject({ written: true });
    await alien.close();
    const ours = writerOn(database);
    expect(await ours.tick()).toEqual({ written: false, reason: "invalid_latest" });
    await ours.close();
  });

  it("refuses to re-anchor a chain that diverged from what it last attested", async () => {
    const database = await withEvents("laundering", 30);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    const [anchor] = await storedCheckpoints(database);
    if (anchor === undefined) {
      throw new Error("no checkpoint");
    }
    // The attack the writer must not launder: hold the database, wipe the chain, rebuild a
    // fabricated one past the policy threshold, and wait for a tick. A writer that signed whatever
    // head it found would hand over a genuine signature over fabricated history.
    await database.run("alter table audit_events disable rule audit_events_no_delete");
    await database.run("delete from audit_events");
    await database.run("alter table audit_events enable rule audit_events_no_delete");
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(60)) {
      await sink.record(event);
    }
    expect(await writer.tick()).toEqual({ written: false, reason: "chain_diverged" });
    // Still exactly one checkpoint: the fabricated head never got signed.
    expect(await storedCheckpoints(database)).toHaveLength(1);
    // And the old checkpoint still exposes the rebuild to any verifier that holds it.
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [anchor],
        checkpointVerifier: keys.verifier,
      }),
    ).toMatchObject({ valid: false, anchored: true });
    await writer.close();

    // A chain shorter than what was attested is divergence too, not "nothing new yet".
    const shrunk = await withEvents("shrunk", 30);
    const second = writerOn(shrunk);
    expect(await second.tick()).toMatchObject({ written: true });
    await shrunk.run("alter table audit_events disable rule audit_events_no_delete");
    await shrunk.run("delete from audit_events where sequence_number > 10");
    await shrunk.run("alter table audit_events enable rule audit_events_no_delete");
    expect(await second.tick()).toEqual({ written: false, reason: "chain_diverged" });
    await second.close();
  });

  it("keeps anchoring past an unverifiable checkpoint row it cannot delete", async () => {
    const database = await withEvents("junk_row", 20);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    // An attacker inserts a high-sequence row with a well-formed but meaningless signature. Every
    // CHECK passes, and the append-only rule means nobody can remove it.
    await database.run(
      "insert into audit_checkpoints (sequence_number, hash, recorded_at, signature_key_id, signature_value) " +
        "values (999999, decode(repeat('cc',32),'hex'), date_trunc('milliseconds', now()), " +
        "'0123456789abcdef0123456789abcdef', decode(repeat('dd',64),'hex'))",
    );
    // The writer looks past it to the newest checkpoint its own key signed, instead of stalling.
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(20, 20)) {
      await sink.record(event);
    }
    expect(await writer.tick()).toMatchObject({ written: true });
    await writer.close();
    const sequences = (await storedCheckpoints(database)).map((c) => c.checkpoint.sequenceNumber);
    expect(sequences).toContain(40);
  });

  it("detects a truncated tail that the bare chain reports as valid", async () => {
    const database = await withEvents("truncation", 30);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    await writer.close();
    const [anchor] = await storedCheckpoints(database);
    if (anchor === undefined) {
      throw new Error("no checkpoint");
    }
    // The attacker holds the database: they disable the append-only rule and cut the tail.
    await database.run("alter table audit_events disable rule audit_events_no_delete");
    const cut = await database.run("delete from audit_events where sequence_number > 25");
    expect(cut.rowCount).toBe(5);
    await database.run("alter table audit_events enable rule audit_events_no_delete");
    // Unanchored, the shortened chain is indistinguishable from a genuine one.
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: true,
      anchored: false,
      checked: 25,
    });
    // With the checkpoint, the missing head is named.
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [anchor],
        checkpointVerifier: keys.verifier,
      }),
    ).toMatchObject({
      valid: false,
      anchored: true,
      firstBreakAt: { sequenceNumber: 30n, reason: "checkpoint_truncated", checkpointIndex: 0 },
    });
  });

  it("detects an emptied table and a chain rebuilt from scratch", async () => {
    const database = await withEvents("rebuild", 15);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    await writer.close();
    const [anchor] = await storedCheckpoints(database);
    if (anchor === undefined) {
      throw new Error("no checkpoint");
    }
    const original = anchor.checkpoint.hash;
    // Empty the table and write a brand-new, internally perfect chain of the same length.
    await database.run("alter table audit_events disable rule audit_events_no_delete");
    await database.run("delete from audit_events");
    await database.run("alter table audit_events enable rule audit_events_no_delete");
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: true,
      anchored: false,
      checked: 0,
    });
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(15)) {
      await sink.record(event);
    }
    const rebuilt = await database.db
      .select({ hash: auditEvents.hash })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    // The rebuilt chain recomputes perfectly: every hash is right, so an unanchored verify passes.
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: true,
      anchored: false,
      checked: 15,
    });
    // But the writer's clock is in each payload, so the new head differs from the signed one.
    expect(Buffer.from(rebuilt[14]?.hash ?? new Uint8Array()).toString("hex")).not.toBe(original);
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [anchor],
        checkpointVerifier: keys.verifier,
      }),
    ).toMatchObject({
      valid: false,
      anchored: true,
      firstBreakAt: { sequenceNumber: 15n, reason: "checkpoint_mismatch", checkpointIndex: 0 },
    });
  });

  it("refuses a forged or foreign-signed checkpoint before reading the chain", async () => {
    const database = await withEvents("forged", 20);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    await writer.close();
    const [anchor] = await storedCheckpoints(database);
    if (anchor === undefined) {
      throw new Error("no checkpoint");
    }
    // An attacker who truncates the chain and rewrites the checkpoint to match cannot sign it.
    const forged: SignedCheckpoint = {
      checkpoint: { ...anchor.checkpoint, sequenceNumber: 10 },
      signature: anchor.signature,
    };
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [forged],
        checkpointVerifier: keys.verifier,
      }),
    ).toEqual({
      valid: false,
      anchored: false,
      checked: 0,
      firstBreakAt: { sequenceNumber: 10n, reason: "checkpoint_bad_signature", checkpointIndex: 0 },
    });
    // Signed with another key: same refusal, and the genuine one still verifies.
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [anchor],
        checkpointVerifier: foreign.verifier,
      }),
    ).toMatchObject({
      valid: false,
      anchored: false,
      firstBreakAt: { reason: "checkpoint_bad_signature", checkpointIndex: 0 },
    });
    expect(
      await verifyAuditChain({
        db: database.db,
        expectedCheckpoints: [anchor],
        checkpointVerifier: keys.verifier,
      }),
    ).toMatchObject({ valid: true, anchored: true });
  });

  it("anchors on the highest of several checkpoints and leaks nothing into failures", async () => {
    const database = await withEvents("several", 40);
    const writer = writerOn(database);
    expect(await writer.tick()).toMatchObject({ written: true });
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(20, 40)) {
      await sink.record(event);
    }
    expect(await writer.tick()).toMatchObject({ written: true });
    await writer.close();
    const anchors = await storedCheckpoints(database);
    expect(anchors.map((a) => a.checkpoint.sequenceNumber)).toEqual([40, 60]);
    const report = await verifyAuditChain({
      db: database.db,
      expectedCheckpoints: anchors,
      checkpointVerifier: keys.verifier,
    });
    expect(report).toMatchObject({ valid: true, anchored: true, checked: 60 });
    // Cut below the lower checkpoint: the first break names a checkpoint, not a hash.
    await database.run("alter table audit_events disable rule audit_events_no_delete");
    await database.run("delete from audit_events where sequence_number > 30");
    await database.run("alter table audit_events enable rule audit_events_no_delete");
    const broken = await verifyAuditChain({
      db: database.db,
      expectedCheckpoints: anchors,
      checkpointVerifier: keys.verifier,
    });
    expect(broken.valid).toBe(false);
    expect(broken.firstBreakAt?.reason).toBe("checkpoint_truncated");
    // No hash, signature or key id anywhere in the report.
    const serialized = JSON.stringify(broken, (_key, value: unknown): unknown =>
      typeof value === "bigint" ? String(value) : value,
    );
    for (const secret of [
      anchors[0]?.checkpoint.hash ?? "",
      anchors[0]?.signature.value ?? "",
      keys.verifier.keyId,
    ]) {
      expect(serialized, serialized).not.toContain(secret);
    }
  });

  it("an insert-only writer role can checkpoint but cannot disable the guards", async () => {
    const database = await withEvents("least_privilege", 0);
    await database.run("INSERT INTO workspaces (id, name) VALUES ('writer', 'Writer')");
    const scoped = createDatabase(database.url, "writer");
    try {
      const sink = createPostgresAuditSink({ db: scoped.db });
      for (const event of sampleEvents(20)) await sink.record(event);
    } finally {
      await scoped.close();
    }
    const role = `cp_writer_${String(process.pid)}`;
    const password = `pw_${String(process.pid)}`;
    await database.run(`DROP ROLE IF EXISTS ${role}`);
    await database.run(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
    const url = new URL(database.url);
    url.username = role;
    url.password = password;
    const writerDb = createDatabase(url.toString());
    try {
      await database.run(`ALTER ROLE ${role} SET evorra.workspace_id = 'writer'`);
      for (const table of ["audit_checkpoints", "audit_events"]) {
        await database.run(
          `CREATE POLICY dedicated_writer ON ${table} TO ${role} USING (workspace_id = 'writer')`,
        );
      }
      await database.run(`GRANT SELECT ON audit_events TO ${role}`);
      await database.run(`GRANT SELECT, INSERT ON audit_checkpoints TO ${role}`);
      await database.run(`GRANT UPDATE ON audit_chain_lock TO ${role}`);
      const writer = createCheckpointWriter({
        db: writerDb.db,
        signer: keys.signer,
        verifier: keys.verifier,
        policy: { minEventsBetween: 10, minIntervalMs: 1_000 },
        clock: clockFrom(EPOCH),
      });
      expect(await writer.tick()).toMatchObject({ written: true });
      await writer.close();
      // The guards are not the writer's to remove.
      await expect(
        writerDb.db.execute(
          sql`ALTER TABLE audit_checkpoints DISABLE RULE audit_checkpoints_no_update`,
        ),
      ).rejects.toThrow();
      await expect(writerDb.db.execute(sql`TRUNCATE audit_checkpoints`)).rejects.toThrow();
      // DELETE is not refused, it is silently swallowed by the rule — so the row must survive it.
      await writerDb.db.execute(sql`DELETE FROM audit_checkpoints`);
      const after = await database.run("select count(*)::int as n from audit_checkpoints");
      expect((after.rows[0] as { readonly n: number }).n).toBe(1);
    } finally {
      await writerDb.close();
      for (const table of ["audit_checkpoints", "audit_events"]) {
        await database.run(`DROP POLICY IF EXISTS dedicated_writer ON ${table}`);
      }
      await database.run(
        `REVOKE ALL ON audit_events, audit_checkpoints, audit_chain_lock FROM ${role}`,
      );
      await database.run(`DROP ROLE ${role}`);
    }
  });
});

describe("readLatestSignedCheckpoint", () => {
  it("returns the newest checkpoint this key signed, and nothing for an empty table", async () => {
    const database = await withEvents("ckpt_read", 40);
    expect(
      await readLatestSignedCheckpoint(database.db, { verifier: keys.verifier }),
    ).toBeUndefined();

    const writer = writerOn(database, { policy: { minEventsBetween: 10, minIntervalMs: 1_000 } });
    const first = await writer.tick();
    expect(first.written).toBe(true);
    for (const event of sampleEvents(15)) {
      await createPostgresAuditSink({ db: database.db }).record(event);
    }
    const second = await writer.tick();
    expect(second.written).toBe(true);
    await writer.close();

    const latest = await readLatestSignedCheckpoint(database.db, { verifier: keys.verifier });
    // The newest of the two, carrying the very head the writer signed over.
    expect(latest?.checkpoint).toEqual(second.written ? second.checkpoint : undefined);
    expect(latest?.checkpoint.sequenceNumber).toBe(55);
    // A foreign key sees nothing: a checkpoint it did not sign is not its anchor.
    expect(
      await readLatestSignedCheckpoint(database.db, { verifier: foreign.verifier }),
    ).toBeUndefined();
  });

  it("looks past a planted row that verifies for nobody", async () => {
    const database = await withEvents("ckpt_read_planted", 20);
    const writer = writerOn(database);
    const written = await writer.tick();
    expect(written.written).toBe(true);
    await writer.close();
    // A row with a well-formed but meaningless signature and a far higher sequence number. The
    // append-only rules make it undeletable, so a reader that stopped at the newest row would be
    // stuck on it for good.
    await database.run(
      `insert into audit_checkpoints (sequence_number, hash, recorded_at, signature_key_id, signature_value, created_at)
       values (999999, decode(repeat('ab',32),'hex'), date_trunc('milliseconds', now()), '${keys.signer.keyId}', decode(repeat('cd',64),'hex'), date_trunc('milliseconds', now()))`,
    );
    const latest = await readLatestSignedCheckpoint(database.db, { verifier: keys.verifier });
    expect(latest?.checkpoint.sequenceNumber).toBe(20);
  });
});
