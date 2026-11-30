/**
 * The fallback secret is the difference between a CAPTCHA and a decoration:
 * with a published key, a client can mint a valid challenge cookie for any code
 * it likes. These tests pin down that the fallback cannot reach production.
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

import { MIN_APP_SECRET_LENGTH, appSecret } from "../src/lib/secret.ts";

const saved = { nodeEnv: process.env.NODE_ENV, appSecret: process.env.APP_SECRET };

beforeEach(() => {
  delete process.env.APP_SECRET;
  process.env.NODE_ENV = "test";
});

afterEach(() => {
  if (saved.nodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = saved.nodeEnv;

  if (saved.appSecret === undefined) delete process.env.APP_SECRET;
  else process.env.APP_SECRET = saved.appSecret;
});

describe("appSecret", () => {
  it("refuses to boot in production without a secret", () => {
    process.env.NODE_ENV = "production";
    assert.throws(() => appSecret(), /APP_SECRET is required in production/);
  });

  it("refuses a short production secret", () => {
    process.env.NODE_ENV = "production";
    process.env.APP_SECRET = "short";
    assert.throws(() => appSecret(), /at least 32 bytes/);
  });

  it("accepts a long production secret", () => {
    process.env.NODE_ENV = "production";
    process.env.APP_SECRET = "x".repeat(MIN_APP_SECRET_LENGTH);
    assert.equal(appSecret().length, MIN_APP_SECRET_LENGTH);
  });

  it("keeps the zero-setup fallback outside production", () => {
    const first = appSecret();
    const second = appSecret();
    assert.deepEqual(first, second);
    assert.ok(first.length >= MIN_APP_SECRET_LENGTH);
  });
});
