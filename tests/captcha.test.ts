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

  it("allows exactly one guess per challenge", async () => {
    // A wrong guess consumes the challenge, so a second attempt — even with the
    // right code — finds no row. The previous version of this test looped
    // MAX_CAPTCHA_ATTEMPTS times expecting a counter to stop it, but every
    // iteration after the first already hit a missing row; it passed vacuously.
    const { createCaptcha, verifyCaptcha } = await import("../src/lib/captcha.ts");
    const { svg, cookieValue } = createCaptcha();
    const code = codeFromSvg(svg);

    const wrong = code === "AAAAA" ? "BBBBB" : "AAAAA";
    assert.equal(verifyCaptcha(wrong, cookieValue), false);

    // The row is gone: the correct answer is now refused too.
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
