/**
 * Session lifetime rules.
 *
 * These are the properties a cookie adapter cannot give you for free: an idle
 * window, an absolute ceiling that activity cannot extend, and deletion the
 * moment a session stops being valid.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, beforeEach, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-session-"));
process.env.DATABASE_PATH = path.join(dir, "app.db");

after(() => rmSync(dir, { recursive: true, force: true }));

const T = 1_800_000_000_000; // fixed origin, so the assertions are exact

async function setup() {
  const db = (await import("../src/lib/db.ts")).db;
  const store = await import("../src/lib/session-store.ts");
  return { db, store };
}

async function seedUser(db: Awaited<ReturnType<typeof setup>>["db"]): Promise<number> {
  const result = db
    .prepare("INSERT INTO users (username, password_hash, password_plain) VALUES (?, ?, ?)")
    .run(`user-${Math.random()}`, "unused:hash", "unused");
  return Number(result.lastInsertRowid);
}

describe("session store", () => {
  let db: Awaited<ReturnType<typeof setup>>["db"];
  let store: Awaited<ReturnType<typeof setup>>["store"];

  beforeEach(async () => {
    ({ db, store } = await setup());
    db.prepare("DELETE FROM sessions").run();
  });

  it("resolves a fresh session to its user", async () => {
    const userId = await seedUser(db);
    const { id } = store.createSessionRow(userId, T);

    const { username } = db
      .prepare("SELECT username FROM users WHERE id = ?")
      .get(userId) as { username: string };
    assert.deepEqual(store.findSessionUser(id, T), { id: userId, username });
  });

  it("expires a session that has been idle", async () => {
    const userId = await seedUser(db);

    // Two independent sessions: reading one must not extend the other.
    const alive = store.createSessionRow(userId, T);
    const idle = store.createSessionRow(userId, T);

    assert.notEqual(store.findSessionUser(alive.id, T + store.SESSION_IDLE_TTL_MS - 1), null);
    assert.equal(store.findSessionUser(idle.id, T + store.SESSION_IDLE_TTL_MS + 1), null);

    // The dead row is removed, not merely ignored.
    const left = db.prepare("SELECT COUNT(*) AS n FROM sessions WHERE id = ?").get(idle.id) as {
      n: number;
    };
    assert.equal(left.n, 0);
  });

  it("cannot be kept alive past the absolute ceiling", async () => {
    const userId = await seedUser(db);
    const { id } = store.createSessionRow(userId, T);

    // Activity every 20 minutes keeps the idle timer happy...
    for (let elapsed = 0; elapsed < store.SESSION_ABSOLUTE_TTL_MS; elapsed += 20 * 60 * 1000) {
      store.findSessionUser(id, T + elapsed);
    }

    // ...but the hard ceiling still ends it.
    assert.equal(store.findSessionUser(id, T + store.SESSION_ABSOLUTE_TTL_MS + 1), null);
  });

  it("throttles last_seen_at writes instead of writing on every request", async () => {
    const userId = await seedUser(db);
    const { id } = store.createSessionRow(userId, T);
    const lastSeen = (): number =>
      (db.prepare("SELECT last_seen_at FROM sessions WHERE id = ?").get(id) as {
        last_seen_at: number;
      }).last_seen_at;

    store.findSessionUser(id, T + 1_000);
    assert.equal(lastSeen(), T);

    store.findSessionUser(id, T + store.SESSION_TOUCH_INTERVAL_MS + 1);
    assert.equal(lastSeen(), T + store.SESSION_TOUCH_INTERVAL_MS + 1);
  });

  it("prunes expired rows in bulk", async () => {
    const userId = await seedUser(db);
    const alive = store.createSessionRow(userId, T);
    const dead = store.createSessionRow(userId, T - store.SESSION_ABSOLUTE_TTL_MS - 1);

    store.pruneExpiredSessions(T);

    const ids = (db.prepare("SELECT id FROM sessions").all() as Array<{ id: string }>).map(
      (row) => row.id,
    );
    assert.deepEqual(ids, [alive.id]);
    assert.equal(ids.includes(dead.id), false);
  });

  it("deletes a session on demand", async () => {
    const userId = await seedUser(db);
    const { id } = store.createSessionRow(userId, T);

    store.deleteSessionRow(id);
    assert.equal(store.findSessionUser(id, T), null);
  });
});
