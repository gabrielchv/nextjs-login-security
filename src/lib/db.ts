import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";

export type UserRow = {
  id: number;
  username: string;
  password_hash: string;
};

/**
 * Default location for the demo database. `DATABASE_PATH` overrides it so a
 * deployment (or a test) can keep state somewhere other than the working
 * directory — the alternative is tests and a dev server writing to the same
 * file, which makes a test's cleanup step destroy the server's accounts.
 */
const DB_PATH = process.env.DATABASE_PATH
  ? path.resolve(process.env.DATABASE_PATH)
  : path.join(process.cwd(), "data", "app.db");

function createConnection(): Database.Database {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  // Two processes (the dev server and a CLI/seed run, or two server workers)
  // can touch the file at once. Wait for the write lock instead of failing
  // immediately with SQLITE_BUSY.
  db.pragma("busy_timeout = 5000");
  db.pragma("foreign_keys = ON");
  migrate(db);
  return db;
}

function migrate(db: Database.Database) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      username      TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id           TEXT PRIMARY KEY,
      user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at   INTEGER NOT NULL,
      expires_at   INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS login_attempts (
      username     TEXT PRIMARY KEY,
      failures     INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      updated_at   INTEGER NOT NULL DEFAULT 0
    );

    -- CAPTCHA answers never leave the server. The cookie only carries a random
    -- id, so there is no MAC in the client's hands to brute-force offline.
    CREATE TABLE IF NOT EXISTS captcha_challenges (
      id         TEXT PRIMARY KEY,
      code_hash  TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      attempts   INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
  `);

  // Databases created by an older version predate `last_seen_at`. CREATE TABLE
  // IF NOT EXISTS does not add columns, so migrate explicitly.
  const sessionColumns = db
    .prepare("PRAGMA table_info(sessions)")
    .all() as Array<{ name: string }>;
  if (!sessionColumns.some((column) => column.name === "last_seen_at")) {
    db.exec("ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0");
  }

  // Rows written by the flat-lockout version have no timestamp; treat them as
  // fresh so an upgrade does not silently wipe an active lock.
  const attemptColumns = db
    .prepare("PRAGMA table_info(login_attempts)")
    .all() as Array<{ name: string }>;
  if (!attemptColumns.some((column) => column.name === "updated_at")) {
    db.exec("ALTER TABLE login_attempts ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0");
    db.prepare("UPDATE login_attempts SET updated_at = ?").run(Date.now());
  }
  db.exec(
    "CREATE INDEX IF NOT EXISTS idx_login_attempts_updated ON login_attempts(updated_at)",
  );

  // Every GET /api/captcha inserts a challenge and runs a cleanup DELETE keyed on
  // `expires_at`, and creating a session runs a cleanup DELETE keyed on
  // `expires_at` / `last_seen_at`. Without an index each is a full table scan on
  // an unauthenticated request — and the captcha table grows with every visit.
  db.exec("CREATE INDEX IF NOT EXISTS idx_captcha_expires ON captcha_challenges(expires_at)");
  db.exec("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)");
  db.exec("CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen_at)");

  // A user table that carries both a hash and the password it hashes makes the
  // hash pointless: any read of the table is a credential dump. The vulnerable
  // demo route never needed the plaintext — its payloads bypass the password
  // predicate with a comment — so the column is dropped, data and all.
  const userColumns = db
    .prepare("PRAGMA table_info(users)")
    .all() as Array<{ name: string }>;
  if (userColumns.some((column) => column.name === "password_plain")) {
    db.exec("ALTER TABLE users DROP COLUMN password_plain");
  }
}

// Next.js reloads modules in dev, so the connection is cached on globalThis to
// avoid opening a new file handle on every hot reload.
const globalForDb = globalThis as unknown as { __appDb?: Database.Database };

export const db: Database.Database = globalForDb.__appDb ?? createConnection();

if (process.env.NODE_ENV !== "production") {
  globalForDb.__appDb = db;
}
