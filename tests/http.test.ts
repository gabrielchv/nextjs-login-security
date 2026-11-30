/**
 * Small response and request-shape rules that every auth route depends on.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

const dir = mkdtempSync(path.join(tmpdir(), "login-security-http-"));
process.env.DATABASE_PATH = path.join(dir, "app.db");

after(() => rmSync(dir, { recursive: true, force: true }));

describe("isJsonRequest", () => {
  it("accepts application/json with parameters", async () => {
    const { isJsonRequest } = await import("../src/lib/http.ts");
    for (const value of ["application/json", "application/json; charset=utf-8", " APPLICATION/JSON "]) {
      assert.equal(
        isJsonRequest(new Request("http://localhost/", { headers: { "content-type": value } })),
        true,
        value,
      );
    }
  });

  it("rejects the content types an HTML form can send", async () => {
    const { isJsonRequest } = await import("../src/lib/http.ts");
    for (const value of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]) {
      assert.equal(
        isJsonRequest(new Request("http://localhost/", { headers: { "content-type": value } })),
        false,
        value,
      );
    }
    assert.equal(isJsonRequest(new Request("http://localhost/")), false);
  });
});

describe("login route", () => {
  it("rejects a non-JSON body before doing any work", async () => {
    const { POST } = await import("../src/app/api/login/route.ts");

    const response = await POST(
      new Request("http://localhost/api/login", {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: "username=alice&password=x",
      }),
    );

    assert.equal(response.status, 415);
    assert.equal(response.headers.get("cache-control"), "no-store");
  });
});
