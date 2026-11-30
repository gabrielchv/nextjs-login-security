import { cookies } from "next/headers";
import { CSRF_COOKIE, generateCsrfToken } from "./csrf";

/**
 * Cookie half of the CSRF token, kept out of `csrf.ts` on purpose.
 *
 * `csrf.ts` is imported by `src/proxy.ts`, which runs before rendering. Pulling
 * `next/headers` into that module would tie a pure comparison helper to a
 * request-scoped API it does not need. Only route handlers and server
 * components import this file.
 */
const CSRF_COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: "lax" as const,
  path: "/",
  secure: process.env.NODE_ENV === "production",
};

/**
 * Replaces the CSRF token and returns the new one.
 *
 * Called after a login or a logout. The token a visitor had before
 * authenticating was issued to an anonymous session; carrying it across the
 * privilege change means a page that captured it earlier is still usable
 * against the authenticated session. Rotation closes that window and costs one
 * cookie write.
 */
export async function rotateCsrfToken(): Promise<string> {
  const token = generateCsrfToken();
  const jar = await cookies();
  jar.set(CSRF_COOKIE, token, CSRF_COOKIE_OPTIONS);
  return token;
}
