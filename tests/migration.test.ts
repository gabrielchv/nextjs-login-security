/**
 * An existing database from before the hardening must be upgraded in place.
 *
 * `CREATE TABLE IF NOT EXISTS` silently keeps the old shape, so every schema
 * change since the first release needs an explicit step. This file starts from
 * the original schema — plaintext password column and all — and checks that
 * opening it with the current code migrates it without losing accounts.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import Database from "better-sqlite3";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-migration-"));
const file = path.join(dir, "legacy.db");
process.env.DATABASE_PATH = file;

after(() => rmSync(dir, { recursive: true, force: true }));

describe("migrating a legacy database", () => {
  it("drops the plaintext column but keeps the accounts", async () => {
    // The schema as it shipped before this change.
    const legacy = new Database(file);
    legacy.exec(`
      CREATE TABLE users (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        username       TEXT UNIQUE NOT NULL,
        password_hash  TEXT NOT NULL,
        password_plain TEXT NOT NULL
      );
      CREATE TABLE sessions (
        id         TEXT PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE login_attempts (
        username     TEXT PRIMARY KEY,
        failures     INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER
      );
    `);
    legacy
      .prepare("INSERT INTO users (username, password_hash, password_plain) VALUES (?, ?, ?)")
      .run("alice", "salt:hash", "senha123");
    legacy.close();

    // Opening it runs the migrations.
    const { db } = await import("../src/lib/db.ts");

    const columns = db.prepare("PRAGMA table_info(users)").all() as Array<{ name: string }>;
    assert.equal(columns.some((column) => column.name === "password_plain"), false);

    const sessionColumns = db.prepare("PRAGMA table_info(sessions)").all() as Array<{
      name: string;
    }>;
    assert.ok(sessionColumns.some((column) => column.name === "last_seen_at"));

    const user = db.prepare("SELECT username, password_hash FROM users").get() as {
      username: string;
      password_hash: string;
    };
    assert.deepEqual(user, { username: "alice", password_hash: "salt:hash" });
  });
});
