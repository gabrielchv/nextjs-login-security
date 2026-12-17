import { db } from "./db";

/** Wrong passwords allowed before the first lock. */
export const MAX_ATTEMPTS = 5;

/**
 * How long each further failure locks the account, by attempt number.
 *
 * A flat 15-minute lock is a curfew an attacker can impose on any user with
 * five requests: the attacker is not trying to get in, only to keep the real
 * user out. Escalating from 30 seconds means a single burst costs the victim
 * half a minute, while a sustained guessing run still climbs to the 15-minute
 * ceiling where it is expensive for the attacker and cheap for everyone else.
 *
 * The counter is not reset when a lock is applied, and is reset on a successful
 * login — so one attacker cannot hand the next one a fresh clock.
 */
export const LOCK_STEPS_MS = [30_000, 60_000, 120_000, 300_000, 900_000] as const;

/** Rows older than this are not evidence of anything and are removed. */
export const STALE_ATTEMPT_MS = 1000 * 60 * 60 * 24 * 7;

export type LockState = { locked: boolean; retryAfterSeconds: number };

type AttemptRow = {
  username: string;
  failures: number;
  locked_until: number | null;
  updated_at: number;
};

/** Attempts are counted per account, case-insensitively. */
function key(username: string): string {
  return username.trim().toLowerCase();
}

/** Lock length for the n-th consecutive failure. */
export function lockDurationFor(failures: number): number {
  const step = Math.min(
    Math.max(failures, MAX_ATTEMPTS) - MAX_ATTEMPTS,
    LOCK_STEPS_MS.length - 1,
  );
  return LOCK_STEPS_MS[step];
}

function read(username: string): AttemptRow | undefined {
  return db
    .prepare(
      "SELECT username, failures, locked_until, updated_at FROM login_attempts WHERE username = ?",
    )
    .get(key(username)) as AttemptRow | undefined;
}

export function checkLock(username: string, now = Date.now()): LockState {
  const row = read(username);
  const lockedUntil = row?.locked_until ?? 0;
  const remaining = lockedUntil - now;

  if (remaining > 0) {
    return { locked: true, retryAfterSeconds: Math.ceil(remaining / 1000) };
  }
  return { locked: false, retryAfterSeconds: 0 };
}

/** How many tries are left before the next lock. */
export function attemptsLeft(username: string): number {
  const row = read(username);
  const failures = row?.failures ?? 0;
  if (failures < MAX_ATTEMPTS) return MAX_ATTEMPTS - failures;
  // Already past the threshold: the next failure locks immediately.
  return 0;
}

/**
 * Drops rows nobody is looking at any more.
 *
 * Without this, every username an attacker invents leaves a permanent row:
 * the login form becomes an unbounded-write primitive against the database.
 */
export function pruneStaleAttempts(now = Date.now()): number {
  return db
    .prepare("DELETE FROM login_attempts WHERE updated_at <= ?")
    .run(now - STALE_ATTEMPT_MS).changes;
}

/**
 * Records one failed login. Returns the resulting lock state, so the caller can
 * answer 429 with the right `Retry-After`.
 */
export function registerFailure(username: string, now = Date.now()): LockState {
  const name = key(username);
  const existing = read(name);

  // A row older than the staleness window is not evidence of anything, so its
  // count is ignored as if it were absent. `pruneStaleAttempts` only ran when
  // `failures === 1` — i.e. for a *new* name — so a stale row for a known name
  // was read, incremented, and immediately earned a lock: four failures a week
  // ago plus one today locked the account at once.
  const stale = existing !== undefined && existing.updated_at <= now - STALE_ATTEMPT_MS;
  const failures = (stale ? 0 : (existing?.failures ?? 0)) + 1;

  // A new name is a new row, so clean up while the table is growing rather than
  // on a timer this process does not own.
  if (failures === 1) pruneStaleAttempts(now);

  if (failures >= MAX_ATTEMPTS) {
    const lockMs = lockDurationFor(failures);
    db.prepare(
      `INSERT INTO login_attempts (username, failures, locked_until, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(username) DO UPDATE SET
         failures = excluded.failures,
         locked_until = excluded.locked_until,
         updated_at = excluded.updated_at`,
    ).run(name, failures, now + lockMs, now);
    return { locked: true, retryAfterSeconds: Math.ceil(lockMs / 1000) };
  }

  db.prepare(
    `INSERT INTO login_attempts (username, failures, locked_until, updated_at)
     VALUES (?, ?, NULL, ?)
     ON CONFLICT(username) DO UPDATE SET
       failures = excluded.failures,
       locked_until = NULL,
       updated_at = excluded.updated_at`,
  ).run(name, failures, now);

  return { locked: false, retryAfterSeconds: 0 };
}

export function clearFailures(username: string): void {
  db.prepare("DELETE FROM login_attempts WHERE username = ?").run(key(username));
}
