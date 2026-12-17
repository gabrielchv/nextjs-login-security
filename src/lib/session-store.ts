/**
 * Session storage, independent of Next's cookie API.
 *
 * Keeping this separate from `session.ts` is what makes session lifetime
 * testable: the cookie adapter can only run inside a request, while the rules a
 * security review actually cares about — rotation, idle expiry, the absolute
 * ceiling — are pure database decisions that a test can drive with a fake clock.
 */
import { randomBytes } from "node:crypto";
import { db } from "./db";

/** A session with no activity for this long is over. */
export const SESSION_IDLE_TTL_MS = 1000 * 60 * 30;

/**
 * Hard ceiling on a session's age, regardless of activity. An idle timeout
 * alone lets a stolen cookie stay alive forever as long as it is used.
 */
export const SESSION_ABSOLUTE_TTL_MS = 1000 * 60 * 60 * 8;

/** Do not write `last_seen_at` on every request; once a minute is enough. */
export const SESSION_TOUCH_INTERVAL_MS = 1000 * 60;

export type SessionUser = { id: number; username: string };

type JoinRow = {
  user_id: number;
  username: string;
  created_at: number;
  expires_at: number;
  last_seen_at: number;
};

export function deleteSessionRow(id: string): void {
  db.prepare("DELETE FROM sessions WHERE id = ?").run(id);
}

/** Removes rows that can no longer authenticate anyone. */
export function pruneExpiredSessions(now = Date.now()): number {
  // Rows written before `last_seen_at` existed carry 0; `findSessionUser` falls
  // back to `created_at` for those, so the prune must too — otherwise a legacy
  // session that still authenticates is deleted by the next login's housekeeping.
  const idleCutoff = now - SESSION_IDLE_TTL_MS;
  const result = db
    .prepare(
      `DELETE FROM sessions
       WHERE expires_at <= ?
          OR (last_seen_at > 0 AND last_seen_at <= ?)
          OR (last_seen_at = 0 AND created_at <= ?)`,
    )
    .run(now, idleCutoff, idleCutoff);
  return result.changes;
}

export function createSessionRow(
  userId: number,
  now = Date.now(),
): { id: string; expiresAt: number } {
  const id = randomBytes(32).toString("hex");
  const expiresAt = now + SESSION_ABSOLUTE_TTL_MS;

  pruneExpiredSessions(now);
  db.prepare(
    `INSERT INTO sessions (id, user_id, created_at, expires_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(id, userId, now, expiresAt, now);

  return { id, expiresAt };
}

/**
 * Resolves a session id to its user, enforcing both expiry rules.
 *
 * An expired or idle session is deleted on sight: leaving the row would keep a
 * stolen cookie valid if the clock were ever rolled back, and it grows the
 * table without bound.
 */
export function findSessionUser(
  id: string,
  now = Date.now(),
): SessionUser | null {
  const row = db
    .prepare(
      `SELECT sessions.user_id       AS user_id,
              sessions.created_at    AS created_at,
              sessions.expires_at    AS expires_at,
              sessions.last_seen_at  AS last_seen_at,
              users.username         AS username
         FROM sessions
         JOIN users ON users.id = sessions.user_id
        WHERE sessions.id = ?`,
    )
    .get(id) as JoinRow | undefined;

  if (!row) return null;

  // Rows created before `last_seen_at` existed carry 0; fall back to creation.
  const lastSeen = row.last_seen_at > 0 ? row.last_seen_at : row.created_at;
  const idleDeadline = lastSeen + SESSION_IDLE_TTL_MS;

  if (row.expires_at <= now || idleDeadline <= now) {
    deleteSessionRow(id);
    return null;
  }

  if (now - lastSeen >= SESSION_TOUCH_INTERVAL_MS) {
    db.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?").run(now, id);
  }

  return { id: row.user_id, username: row.username };
}
