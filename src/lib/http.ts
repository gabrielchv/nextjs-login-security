import { NextResponse } from "next/server";

/**
 * Responses from an authentication route must never be stored.
 *
 * A shared cache that keeps a `200 {"ok":true}` for `/api/login` can serve it
 * to the next visitor, and a cached error can hide a lockout that has since
 * cleared. These responses are per-request by definition.
 */
export const NO_STORE = { "Cache-Control": "no-store" } as const;

/**
 * True for `application/json` (parameters such as `charset=utf-8` allowed).
 *
 * Requiring JSON is a small CSRF belt-and-braces: HTML forms can only send
 * `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain`,
 * so a cross-site form post is rejected before the CSRF check even runs.
 */
export function isJsonRequest(request: Request): boolean {
  const contentType = request.headers.get("content-type") ?? "";
  return contentType.split(";")[0]!.trim().toLowerCase() === "application/json";
}

export function jsonResponse(
  body: unknown,
  init: { status: number; headers?: Record<string, string> },
): NextResponse {
  return NextResponse.json(body, {
    status: init.status,
    headers: { ...NO_STORE, ...init.headers },
  });
}
