/**
 * Lockout has two jobs that pull in opposite directions: make guessing
 * expensive, and do not hand an attacker a way to lock a real user out. These
 * tests pin down the compromise — escalate on abuse, recover quickly from a
 * single burst, and forget stale rows.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, beforeEach, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-ratelimit-"));
process.env.DATABASE_PATH = path.join(dir, "app.db");

after(() => rmSync(dir, { recursive: true, force: true }));

const T = 1_800_000_000_000;

async function load() {
  const limits = await import("../src/lib/ratelimit.ts");
  const { db } = await import("../src/lib/db.ts");
  return { limits, db };
}

describe("login lockout", () => {
  let limits: Awaited<ReturnType<typeof load>>["limits"];
  let db: Awaited<ReturnType<typeof load>>["db"];

  beforeEach(async () => {
    ({ limits, db } = await load());
    db.prepare("DELETE FROM login_attempts").run();
  });

  it("locks for 30 seconds on the fifth failure, not fifteen minutes", async () => {
    for (let attempt = 1; attempt < limits.MAX_ATTEMPTS; attempt += 1) {
      assert.equal(limits.registerFailure("alice", T).locked, false);
    }

    const state = limits.registerFailure("alice", T);
    assert.deepEqual(state, { locked: true, retryAfterSeconds: 30 });

    assert.equal(limits.checkLock("alice", T + 1_000).locked, true);
    assert.equal(limits.checkLock("alice", T + 30_001).locked, false);
  });

  it("escalates for an attacker who keeps going", async () => {
    for (let attempt = 0; attempt < limits.MAX_ATTEMPTS; attempt += 1) {
      limits.registerFailure("bob", T);
    }

    // The lock did not reset the counter, so the next failure is longer.
    const second = limits.registerFailure("bob", T + 31_000);
    assert.equal(second.locked, true);
    assert.equal(second.retryAfterSeconds, 60);

    const third = limits.registerFailure("bob", T + 31_000 + 61_000);
    assert.equal(third.retryAfterSeconds, 120);
  });

  it("caps the escalation at fifteen minutes", async () => {
    let now = T;
    let retry = 0;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const state = limits.registerFailure("eve", now);
      if (state.locked) {
        retry = state.retryAfterSeconds;
        now += state.retryAfterSeconds * 1000 + 1;
      }
    }
    assert.equal(retry, 900);
  });

  it("starts over after a successful login", async () => {
    for (let attempt = 0; attempt < limits.MAX_ATTEMPTS; attempt += 1) {
      limits.registerFailure("carol", T);
    }
    limits.clearFailures("carol");

    for (let attempt = 1; attempt < limits.MAX_ATTEMPTS; attempt += 1) {
      assert.equal(limits.registerFailure("carol", T).locked, false);
    }
    assert.equal(limits.registerFailure("carol", T).retryAfterSeconds, 30);
  });

  it("counts usernames case-insensitively", async () => {
    for (let attempt = 0; attempt < limits.MAX_ATTEMPTS; attempt += 1) {
      limits.registerFailure(attempt % 2 === 0 ? "Dave" : "dave", T);
    }
    assert.equal(limits.checkLock("DAVE", T + 1).locked, true);
  });

  it("forgets rows that are a week old", async () => {
    limits.registerFailure("ancient", T - limits.STALE_ATTEMPT_MS - 1);
    assert.equal(limits.pruneStaleAttempts(T), 1);

    const rows = db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get() as { n: number };
    assert.equal(rows.n, 0);
  });
});


describe("stale attempt rows", () => {
  it("are forgotten, not counted, when the same username fails again", async () => {
    // `pruneStaleAttempts` only ran when `failures === 1` — i.e. for a new
    // username. A stale row for a known name was read, incremented and earned a
    // lock immediately: four failures a week ago plus today's locked the account.
    const { limits, db } = await load();
    db.prepare("DELETE FROM login_attempts").run();

    const longAgo = T - limits.STALE_ATTEMPT_MS - 1000;
    for (let i = 0; i < 4; i += 1) limits.registerFailure("alice", longAgo);

    const after = limits.registerFailure("alice", T);

    assert.equal(after.locked, false, "a stale row from a week ago locked the account");
    const row = db
      .prepare("SELECT failures FROM login_attempts WHERE username = ?")
      .get("alice") as { failures: number };
    assert.equal(row.failures, 1, "the stale count should have been discarded");
  });
});
