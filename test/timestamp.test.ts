import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { probeTimestampAuthority, requestTimestamp, TimestampError, timestampFailure } from "../src/cloud/timestamp.js";
import { timestampUrlSchema } from "../src/admin-models.js";
import { timestampSummary } from "../src/release-models.js";
import { timestampAuthorityFixture } from "./support/timestamp-authority.js";

test("time-stamp URLs must be plain http(s) without credentials or fragments", () => {
  for (const value of ["http://timestamp.digicert.com", "https://tsa.example.org/tsr", "http://10.0.0.5:8080/ts"]) {
    assert.ok(timestampUrlSchema.safeParse(value).success, value);
  }
  for (const value of ["", "ftp://tsa.example.org", "https://user:pass@tsa.example.org", "https://tsa.example.org/#x", "keine url"]) {
    assert.equal(timestampUrlSchema.safeParse(value).success, false, value);
  }
});
test("English timestamp summaries localize labels while retaining authority and diagnostic details", () => {
  assert.equal(timestampSummary(undefined, "en"), undefined);
  assert.match(timestampSummary({ status: "GRANTED", authority: "https://tsa.example.org", time: "2026-11-25T12:00:00Z" }, "en")!, /^Timestamped at .*25 Nov 2026.*\(https:\/\/tsa\.example\.org\)\.$/);
  assert.equal(timestampSummary({ status: "FAILED", authority: "https://tsa.example.org", error: "HTTP 503" }, "en"),
    "Warning: timestamp failed (HTTP 503). The file is signed without a timestamp; the signature is valid only until the certificate expires.");
});

test("RFC 3161 requests return a token bound to the digest and reject unusable authorities", async t => {
  const authority = await timestampAuthorityFixture();
  t.after(authority.cleanup);
  const digest = createHash("sha256").update("signature bytes").digest();
  const stamp = await requestTimestamp(authority.url, digest);
  assert.ok(stamp.token.includes(digest), "the token carries the requested message imprint");
  assert.ok(Math.abs(Date.parse(stamp.time) - Date.now()) < 120000, "generation time is current");
  await probeTimestampAuthority(authority.url);
  for (const [mode, message] of [
    ["http-error", /HTTP 503/], ["garbage", /keine gueltige RFC-3161/], ["foreign-imprint", /bezieht sich nicht auf die angefragte Signatur/],
  ] as const) {
    authority.setMode(mode);
    await assert.rejects(requestTimestamp(authority.url, digest), error => error instanceof TimestampError && message.test(error.message), mode);
  }
  await assert.rejects(requestTimestamp("http://127.0.0.1:9/unreachable", digest), /nicht erreichbar/);
  assert.deepEqual(timestampFailure(authority.url, new TimestampError("Zeitstempelserver antwortete mit HTTP 503.")),
    { status: "FAILED", authority: authority.url, error: "Zeitstempelserver antwortete mit HTTP 503." });
  assert.match(timestampSummary({ status: "FAILED", authority: authority.url, error: "HTTP 503" })!, /^Warnung: Zeitstempel fehlgeschlagen \(HTTP 503\)\. Die Datei ist signiert/);
  assert.match(timestampSummary({ status: "GRANTED", authority: authority.url, time: stamp.time })!, /^Mit Zeitstempel vom /);
});
