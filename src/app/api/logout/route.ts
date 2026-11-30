import { cookies } from "next/headers";
import {
  CSRF_COOKIE,
  CSRF_FIELD,
  isSameOriginRequest,
  verifyCsrfToken,
} from "@/lib/csrf";
import { rotateCsrfToken } from "@/lib/csrf-server";
import { isJsonRequest, jsonResponse } from "@/lib/http";
import { destroySession } from "@/lib/session";

export async function POST(request: Request) {
  if (!isJsonRequest(request)) {
    return jsonResponse({ error: "Envie o corpo como application/json." }, { status: 415 });
  }

  if (!isSameOriginRequest(request)) {
    return jsonResponse({ error: "Origem não permitida." }, { status: 403 });
  }

  const body = await request.json().catch(() => ({}));
  const jar = await cookies();

  if (!verifyCsrfToken(body?.[CSRF_FIELD], jar.get(CSRF_COOKIE)?.value)) {
    return jsonResponse({ error: "Token CSRF inválido." }, { status: 403 });
  }

  await destroySession();
  // Do not leave the authenticated session's token behind.
  const csrfToken = await rotateCsrfToken();
  return jsonResponse({ ok: true, csrfToken }, { status: 200 });
}
