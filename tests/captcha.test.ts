/**
 * The CAPTCHA has to be expensive to solve and impossible to solve offline.
 *
 * Two properties are under test:
 *  - the cookie carries only a random id, so guessing the code requires the
 *    server and can therefore be counted and capped;
 *  - the stored answer is keyed with APP_SECRET, so a database dump alone is
 *    not a lookup table for every five-character code.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-captcha-"));
process.env.DATABASE_PATH = path.join(dir, "app.db");

after(() => rmSync(dir, { recursive: true, force: true }));

/** The rendered glyphs are the only text nodes in the SVG. */
function codeFromSvg(svg: string): string {
  return [...svg.matchAll(/>([A-Z2-9])<\/text>/g)].map((match) => match[1]).join("");
}

describe("captcha", () => {
  it("accepts the rendered code once and never again", async () => {
    const { createCaptcha, verifyCaptcha } = await import("../src/lib/captcha.ts");
    const { svg, cookieValue } = createCaptcha();
    const code = codeFromSvg(svg);

    assert.equal(code.length, 5);
    assert.equal(verifyCaptcha(code.toLowerCase(), cookieValue), true);
    // Single use: the challenge is consumed by the successful guess.
    assert.equal(verifyCaptcha(code, cookieValue), false);
  });

  it("caps wrong guesses instead of allowing an online brute force", async () => {
    const { createCaptcha, verifyCaptcha, MAX_CAPTCHA_ATTEMPTS } = await import(
      "../src/lib/captcha.ts"
    );
    const { svg, cookieValue } = createCaptcha();
    const code = codeFromSvg(svg);

    const wrong = code === "AAAAA" ? "BBBBB" : "AAAAA";
    for (let attempt = 0; attempt < MAX_CAPTCHA_ATTEMPTS; attempt += 1) {
      assert.equal(verifyCaptcha(wrong, cookieValue), false);
    }

    // Out of attempts: even the right answer is refused, and the row is gone.
    assert.equal(verifyCaptcha(code, cookieValue), false);
    assert.equal(verifyCaptcha(code, cookieValue), false);
  });

  it("rejects an unknown, missing or expired challenge", async () => {
    const { db } = await import("../src/lib/db.ts");
    const { createCaptcha, verifyCaptcha } = await import("../src/lib/captcha.ts");

    assert.equal(verifyCaptcha("ABCDE", "f".repeat(32)), false);
    assert.equal(verifyCaptcha("ABCDE", undefined), false);

    const { svg, cookieValue } = createCaptcha();
    db.prepare("UPDATE captcha_challenges SET expires_at = ? WHERE id = ?").run(
      Date.now() - 1000,
      cookieValue,
    );
    assert.equal(verifyCaptcha(codeFromSvg(svg), cookieValue), false);
  });

  it("puts no MAC in the cookie and no unkeyed hash in the database", async () => {
    const { db } = await import("../src/lib/db.ts");
    const { createCaptcha } = await import("../src/lib/captcha.ts");

    const { svg, cookieValue } = createCaptcha();
    const code = codeFromSvg(svg);

    // Nothing to test guesses against offline.
    assert.match(cookieValue, /^[0-9a-f]{32}$/);

    const row = db
      .prepare("SELECT code_hash FROM captcha_challenges WHERE id = ?")
      .get(cookieValue) as { code_hash: string };
    const plainSha = createHash("sha256").update(code).digest("hex");
    assert.notEqual(row.code_hash, plainSha);
  });
});
