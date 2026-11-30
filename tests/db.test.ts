/**
 * The database must be redirectable. A hardcoded path means `npm test` writes
 * into the same file `npm run dev` is using.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-db-"));
const file = path.join(dir, "app.db");
process.env.DATABASE_PATH = file;

after(() => rmSync(dir, { recursive: true, force: true }));

describe("database connection", () => {
  it("opens the file named by DATABASE_PATH and migrates it", async () => {
    const { db } = await import("../src/lib/db.ts");

    assert.ok(existsSync(file), "the configured database file was not created");

    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
      .all() as Array<{ name: string }>;
    const names = tables.map((table) => table.name);

    assert.ok(names.includes("users"));
    assert.ok(names.includes("sessions"));
    assert.ok(names.includes("login_attempts"));
    assert.ok(names.includes("captcha_challenges"));

    // The password column is a hash. Keeping the plaintext next to it would
    // make the hash decorative.
    const userColumns = db.prepare("PRAGMA table_info(users)").all() as Array<{
      name: string;
    }>;
    assert.equal(userColumns.some((column) => column.name === "password_plain"), false);
  });

  it("does not point at the checked-in dev database", async () => {
    const devPath = path.join(process.cwd(), "data", "app.db");
    assert.notEqual(path.resolve(file), path.resolve(devPath));
  });
});
