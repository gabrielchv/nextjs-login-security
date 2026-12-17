import { createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { db } from "./db";
import { appSecret } from "./secret";

export const CAPTCHA_COOKIE = "captcha_challenge";
export const CAPTCHA_FIELD = "captcha";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I/O/0/1 lookalikes
const CODE_LENGTH = 5;
const TTL_MS = 1000 * 60 * 2;

/**
 * A challenge accepts one guess.
 *
 * With the answer held server-side the cookie carries only a random id, so the
 * code cannot be brute-forced offline; and every attempt consumes the row, so
 * there is no online window either. The `attempts` column remains in the schema
 * from the earlier three-guess design, but a second attempt never finds a row to
 * count against.
 */
export const MAX_CAPTCHA_ATTEMPTS = 1;

/** Live challenges kept at once; older ones are dropped on the next request. */
export const MAX_LIVE_CHALLENGES = 5000;
const WIDTH = 180;
const HEIGHT = 60;

export type Captcha = { svg: string; cookieValue: string };

/**
 * HMAC of the answer, keyed with the server secret.
 *
 * Why a MAC rather than a plain hash: a DB dump should not turn the challenge
 * table into a lookup table for every 5-character code. The secret is not in
 * the database, so the stored value is useless without it.
 */
function hashCode(code: string): string {
  return createHmac("sha256", appSecret()).update(code.toUpperCase()).digest("hex");
}

function randomCode(): string {
  let out = "";
  for (let i = 0; i < CODE_LENGTH; i++) out += ALPHABET[randomInt(ALPHABET.length)];
  return out;
}

function renderSvg(code: string): string {
  const parts: string[] = [];

  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}" viewBox="0 0 ${WIDTH} ${HEIGHT}" role="img" aria-label="captcha">`,
    `<rect width="${WIDTH}" height="${HEIGHT}" fill="#f1f5f9"/>`,
  );

  // Noise drawn behind the glyphs.
  for (let i = 0; i < 6; i++) {
    parts.push(
      `<line x1="${randomInt(WIDTH)}" y1="${randomInt(HEIGHT)}" x2="${randomInt(WIDTH)}" y2="${randomInt(HEIGHT)}" stroke="#94a3b8" stroke-width="${1 + randomInt(2)}" opacity="0.7"/>`,
    );
  }
  for (let i = 0; i < 40; i++) {
    parts.push(
      `<circle cx="${randomInt(WIDTH)}" cy="${randomInt(HEIGHT)}" r="${1 + randomInt(2)}" fill="#94a3b8" opacity="0.6"/>`,
    );
  }

  const step = WIDTH / (CODE_LENGTH + 1);
  for (let i = 0; i < code.length; i++) {
    const x = step * (i + 1) + randomInt(-5, 6);
    const y = HEIGHT / 2 + 10 + randomInt(-6, 7);
    const rotation = randomInt(-28, 29);
    const hue = randomInt(200, 280);
    parts.push(
      `<text x="${x}" y="${y}" font-family="monospace" font-size="34" font-weight="bold"` +
        ` fill="hsl(${hue} 45% 30%)" text-anchor="middle"` +
        ` transform="rotate(${rotation} ${x} ${y})">${code[i]}</text>`,
    );
  }

  // A couple of strokes on top so the glyphs cannot be cleanly segmented.
  for (let i = 0; i < 2; i++) {
    parts.push(
      `<line x1="0" y1="${randomInt(HEIGHT)}" x2="${WIDTH}" y2="${randomInt(HEIGHT)}" stroke="#64748b" stroke-width="1.5" opacity="0.8"/>`,
    );
  }

  parts.push("</svg>");
  return parts.join("");
}

/**
 * Builds a challenge and stores its answer server-side.
 *
 * The previous design put `hmac(code).expiresAt` in the cookie. That is
 * forge-proof, but it is not brute-force-proof: the client holds a MAC of a
 * five-character code, so it can test all 33 million candidates offline, with
 * no server round-trip and no rate limit. Keeping the answer in the database
 * and the cookie to a random id removes the oracle entirely — there is nothing
 * in the cookie to test a guess against.
 */
export function createCaptcha(): Captcha {
  const code = randomCode();
  const id = randomBytes(16).toString("hex");
  const now = Date.now();

  // Opportunistic cleanup: expired challenges are no longer useful to anyone.
  db.prepare("DELETE FROM captcha_challenges WHERE expires_at < ?").run(now);

  // Live challenges are capped. `GET /api/captcha` is unauthenticated and every
  // call inserts a row, so a loop inside the two-minute TTL would grow the table
  // without bound (and every call also triggers the cleanup scan above).
  // Dropping the oldest beyond the cap bounds both at the cost of forcing a
  // fresh challenge on the least recent visitor.
  db.prepare(
    `DELETE FROM captcha_challenges
     WHERE id IN (
       SELECT id FROM captcha_challenges
       ORDER BY created_at ASC
       LIMIT MAX(0, (SELECT COUNT(*) FROM captcha_challenges) - ?)
     )`,
  ).run(MAX_LIVE_CHALLENGES);

  db.prepare(
    `INSERT INTO captcha_challenges (id, code_hash, expires_at, attempts, created_at)
     VALUES (?, ?, ?, 0, ?)`,
  ).run(id, hashCode(code), now + TTL_MS, now);

  return { svg: renderSvg(code), cookieValue: id };
}

function consume(id: string): void {
  db.prepare("DELETE FROM captcha_challenges WHERE id = ?").run(id);
}

export function verifyCaptcha(input: unknown, cookieValue: string | undefined): boolean {
  if (typeof input !== "string" || input.trim().length !== CODE_LENGTH) return false;
  if (!cookieValue) return false;

  const row = db
    .prepare(
      "SELECT code_hash, expires_at, attempts FROM captcha_challenges WHERE id = ?",
    )
    .get(cookieValue) as
    | { code_hash: string; expires_at: number; attempts: number }
    | undefined;

  if (!row) return false;

  if (row.expires_at < Date.now() || row.attempts >= MAX_CAPTCHA_ATTEMPTS) {
    consume(cookieValue);
    return false;
  }

  // Count the guess before evaluating it, so a crash cannot make it free.
  db.prepare("UPDATE captcha_challenges SET attempts = attempts + 1 WHERE id = ?").run(
    cookieValue,
  );

  const actual = Buffer.from(hashCode(input.trim()), "hex");
  const expected = Buffer.from(row.code_hash, "hex");
  const matches =
    actual.length === expected.length && timingSafeEqual(actual, expected);

  // Single use either way: the caller has spent the challenge.
  consume(cookieValue);
  return matches;
}
