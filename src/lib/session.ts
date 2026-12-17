import { cookies } from "next/headers";
import {
  SESSION_ABSOLUTE_TTL_MS,
  createSessionRow,
  deleteSessionRow,
  findSessionUser,
  type SessionUser,
} from "./session-store";

export const SESSION_COOKIE = "session";

export type { SessionUser };

/**
 * Creates a session and points the httpOnly cookie at it.
 *
 * Any session the browser was already carrying is destroyed first. That is
 * session *rotation*: a login must never keep the id the request arrived with,
 * so a pre-set cookie (session fixation) stops being useful the moment the user
 * authenticates. It also means logging in as someone else cannot leave the
 * previous account's session alive in the background.
 */
export async function createSession(userId: number): Promise<string> {
  const jar = await cookies();

  const previous = jar.get(SESSION_COOKIE)?.value;
  if (previous) deleteSessionRow(previous);

  const { id } = createSessionRow(userId);

  jar.set(SESSION_COOKIE, id, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    secure: process.env.NODE_ENV === "production",
    // The cookie lives for the absolute ceiling, not the idle window. It is
    // minted once here and cannot be refreshed from a server component, so a
    // 30-minute cookie timed the whole session out at 30 minutes even while the
    // user was active and the server-side `last_seen_at` was being touched —
    // the sliding idle window never got a chance to slide. The idle rule is
    // enforced server-side by `findSessionUser`, where it applies per request.
    maxAge: SESSION_ABSOLUTE_TTL_MS / 1000,
    priority: "high",
  });

  return id;
}

/** Reads the current session cookie and resolves it to a user, or null. */
export async function getSessionUser(): Promise<SessionUser | null> {
  const jar = await cookies();
  const id = jar.get(SESSION_COOKIE)?.value;
  if (!id) return null;

  return findSessionUser(id);
}

export async function destroySession(): Promise<void> {
  const jar = await cookies();
  const id = jar.get(SESSION_COOKIE)?.value;
  if (id) deleteSessionRow(id);
  jar.delete(SESSION_COOKIE);
}
