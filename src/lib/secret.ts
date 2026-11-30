import { createHash } from "node:crypto";

/** Minimum length for a production secret. 32 bytes is the HMAC key size. */
export const MIN_APP_SECRET_LENGTH = 32;

const DEV_FALLBACK = "nextjs-login-security-dev-secret";

/**
 * HMAC key used to sign the CAPTCHA challenge cookie.
 *
 * In production there is no fallback. A hardcoded default is not a weak key,
 * it is a *published* key: anyone can read this file, sign their own challenge
 * for a code of their choosing, and the CAPTCHA stops being a barrier. Booting
 * with a missing secret is a configuration error, so it fails closed and loudly
 * instead of running with a key the whole world knows.
 *
 * Outside production a stable fallback keeps `npm run dev` zero-setup. It is
 * derived from the same public string, so it is exactly as untrustworthy as it
 * looks — which is fine for a demo on localhost and never for a deployment.
 */
export function appSecret(): Buffer {
  const fromEnv = process.env.APP_SECRET;

  if (fromEnv) {
    if (
      process.env.NODE_ENV === "production" &&
      Buffer.byteLength(fromEnv, "utf8") < MIN_APP_SECRET_LENGTH
    ) {
      throw new Error(
        `APP_SECRET must be at least ${MIN_APP_SECRET_LENGTH} bytes in production`,
      );
    }
    return Buffer.from(fromEnv, "utf8");
  }

  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "APP_SECRET is required in production; refusing to sign CAPTCHA challenges with the public dev key",
    );
  }

  return createHash("sha256").update(DEV_FALLBACK).digest();
}
