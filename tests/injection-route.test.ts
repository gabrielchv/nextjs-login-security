/**
 * The intentionally vulnerable endpoint must not exist in a production build.
 * It is the one route in this project whose absence is a security property.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-injection-"));
process.env.DATABASE_PATH = path.join(dir, "app.db");

const env = process.env as Record<string, string | undefined>;
const savedNodeEnv = env.NODE_ENV;

after(() => {
  env.NODE_ENV = savedNodeEnv;
  rmSync(dir, { recursive: true, force: true });
});

describe("vulnerable login route", () => {
  it("is a 404 in production, even with a valid-looking request", async () => {
    env.NODE_ENV = "production";
    const { POST } = await import("../src/app/api/login-injection/route.ts");

    const response = await POST(
      new Request("http://localhost/api/login-injection", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          username: "' OR '1'='1' --",
          password: "anything",
          csrfToken: "x",
        }),
      }),
    );

    assert.equal(response.status, 404);
    assert.deepEqual(await response.json(), { error: "Not found." });
  });
});
