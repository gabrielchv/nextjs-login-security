import { cookies } from "next/headers";
import { CSRF_COOKIE, CSRF_FIELD, verifyCsrfToken } from "@/lib/csrf";
import { isJsonRequest, jsonResponse } from "@/lib/http";
import { destroySession } from "@/lib/session";

export async function POST(request: Request) {
  if (!isJsonRequest(request)) {
    return jsonResponse({ error: "Envie o corpo como application/json." }, { status: 415 });
  }

  const body = await request.json().catch(() => ({}));
  const jar = await cookies();

  if (!verifyCsrfToken(body?.[CSRF_FIELD], jar.get(CSRF_COOKIE)?.value)) {
    return jsonResponse({ error: "Token CSRF inválido." }, { status: 403 });
  }

  await destroySession();
  return jsonResponse({ ok: true }, { status: 200 });
}
