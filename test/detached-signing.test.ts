import assert from "node:assert/strict";
import { test } from "node:test";
import { sign } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { AuthenticodeSigner } from "../src/signing/authenticode.js";
import { verifyDetachedSignature } from "../src/signing/detached.js";
import { artifactBytes, digest } from "../src/cloud/releases.js";
import { signingCertificateFixture } from "./support/signing-certificate.js";
import { timestampAuthorityFixture } from "./support/timestamp-authority.js";

test("detached signatures carry an RFC 3161 time stamp and stay available with a warning when the authority fails", async t => {
  const fixture = await signingCertificateFixture();
  const authority = await timestampAuthorityFixture();
  t.after(async () => { await authority.cleanup(); await fixture.cleanup(); });
  const { certificate, privateKey } = fixture;
  const credential = { async getToken() { return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 }; } };
  const original = Buffer.from("print('hallo')\n");
  const signer = new AuthenticodeSigner("https://kv-test.vault.azure.net/", credential, async (input, options) => {
    const url = new URL(input.toString());
    if (url.href.startsWith(authority.url)) return fetch(input, options);
    if (options?.method === "POST") return Response.json({ kid: certificate.keyId, value: sign("RSA-SHA256", original, privateKey).toString("base64url") });
    return Response.json({ id: certificate.certificateId, kid: certificate.keyId, cer: certificate.der,
      attributes: { enabled: true }, policy: { key_props: { exportable: false, kty: "RSA" } } });
  });
  const stamped = await signer.sign(original, certificate, AbortSignal.timeout(20000), "hello.py", authority.url);
  assert.ok(!Buffer.isBuffer(stamped));
  assert.equal(stamped.timestamp?.status, "GRANTED");
  const envelope = JSON.parse(stamped.bytes.toString());
  assert.equal(envelope.timestamp.authority, authority.url);
  assert.equal(envelope.timestamp.time, stamped.timestamp?.time);
  verifyDetachedSignature(original, stamped.bytes, certificate);
  const sourcePath = join(fixture.directory, "hello.py"), sidecar = `${sourcePath}.sig.json`;
  await Promise.all([writeFile(sourcePath, original), writeFile(sidecar, stamped.bytes)]);
  const verifier = join("scripts", "verify-detached.mjs");
  assert.match(execFileSync(process.execPath, [verifier, sourcePath, sidecar, certificate.thumbprint], { encoding: "utf8" }),
    /Time stamp of .*link to the signature verified/);
  const foreign = { ...envelope, timestamp: { ...envelope.timestamp, token: Buffer.from("foreign").toString("base64") } };
  assert.throws(() => verifyDetachedSignature(original, Buffer.from(JSON.stringify(foreign)), certificate), "a token for another signature is rejected");
  authority.setMode("http-error");
  const unstamped = await signer.sign(original, certificate, AbortSignal.timeout(20000), "hello.py", authority.url);
  assert.ok(!Buffer.isBuffer(unstamped));
  assert.deepEqual(unstamped.timestamp, { status: "FAILED", authority: authority.url, error: "Zeitstempelserver antwortete mit HTTP 503." });
  assert.equal(JSON.parse(unstamped.bytes.toString()).timestamp, undefined);
  verifyDetachedSignature(original, unstamped.bytes, certificate);
  await writeFile(sidecar, unstamped.bytes);
  assert.match(execFileSync(process.execPath, [verifier, sourcePath, sidecar, certificate.thumbprint], { encoding: "utf8" }), /No time stamp/);
  assert.ok(Buffer.isBuffer(await signer.sign(original, certificate, AbortSignal.timeout(20000), "hello.py")), "no URL: no time stamp");
});

test("detached Vault signatures bind exact bytes and selected key; local verification requires a trusted certificate", async t => {
  const fixture = await signingCertificateFixture();
  t.after(fixture.cleanup);
  const { certificate, privateKey } = fixture;
  const credential = { async getToken() { return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 }; } };
  let original = Buffer.from("");
  let calls = 0;
  let invalidKey = false;
  let badSignature = false;
  let exportable = false;
  const signer = new AuthenticodeSigner("https://kv-test.vault.azure.net/", credential, async (input, options) => {
    const url = new URL(input.toString());
    assert.equal(url.origin, "https://kv-test.vault.azure.net");
    if (options?.method === "POST") {
      calls++;
      assert.equal(options.redirect, "error");
      assert.equal(url.pathname, `${new URL(certificate.keyId).pathname}/sign`);
      assert.equal(url.searchParams.get("api-version"), "7.4");
      const body = JSON.parse(String(options.body));
      assert.deepEqual(body, { alg: "RS256", value: Buffer.from(digest(original), "hex").toString("base64url") });
      return Response.json({ kid: invalidKey ? certificate.keyId.replace(/a{32}$/, "b".repeat(32)) : certificate.keyId,
        value: sign("RSA-SHA256", badSignature ? Buffer.from("different source") : original, privateKey).toString("base64url") });
    }
    return Response.json({ id: certificate.certificateId, kid: certificate.keyId, cer: certificate.der,
      attributes: { enabled: true }, policy: { key_props: { exportable, kty: "RSA" } } });
  });
  for (const [filename, source] of [
    ["hello.py", "\ufeffprint('hallo')\r\n"], ["Hello.java", "class Hello {}\n"], ["hello.JS", "console.log('hallo');\n"],
  ] as const) {
    original = Buffer.from(source);
    const saved = Buffer.from(original);
    const signal = AbortSignal.timeout(10000);
    const artifact = artifactBytes(await signer.sign(original, certificate, signal, filename));
    await signer.verify(original, artifact, certificate, signal, filename);
    assert.deepEqual(original, saved);
    assert.equal(JSON.parse(artifact.toString()).sourceSha256, digest(original));
    assert.throws(() => verifyDetachedSignature(Buffer.concat([original, Buffer.from("\n")]), artifact, certificate));
    const changed = JSON.parse(artifact.toString());
    changed.signature = Buffer.alloc(256).toString("base64");
    assert.throws(() => verifyDetachedSignature(original, Buffer.from(JSON.stringify(changed)), certificate));
    assert.throws(() => verifyDetachedSignature(original, artifact, { ...certificate, thumbprint: "B".repeat(64) }));
    const unknownAlgorithm = { ...JSON.parse(artifact.toString()), algorithm: "ML-DSA-65" };
    assert.throws(() => verifyDetachedSignature(original, Buffer.from(JSON.stringify(unknownAlgorithm)), certificate));
    const sourcePath = join(fixture.directory, filename);
    const sidecar = `${sourcePath}.sig.json`;
    await Promise.all([writeFile(sourcePath, original), writeFile(sidecar, artifact)]);
    const verifier = join("scripts", "verify-detached.mjs");
    const output = execFileSync(process.execPath, [verifier, sourcePath, sidecar, certificate.thumbprint], { encoding: "utf8" });
    assert.match(output, /Signature valid/);
    assert.throws(() => execFileSync(process.execPath, [verifier, sourcePath, sidecar, "B".repeat(64)], { stdio: "pipe" }));
    const unknownSidecar = `${sourcePath}.unknown.sig.json`;
    await writeFile(unknownSidecar, JSON.stringify(unknownAlgorithm));
    assert.throws(() => execFileSync(process.execPath, [verifier, sourcePath, unknownSidecar, certificate.thumbprint], { stdio: "pipe" }),
      (error: { stderr?: Buffer }) => /Signature algorithm ML-DSA-65 is not supported by this verifier/.test(String(error.stderr)));
    await writeFile(sourcePath, Buffer.concat([original, Buffer.from("tampered")]));
    assert.throws(() => execFileSync(process.execPath, [verifier, sourcePath, sidecar, certificate.thumbprint], { stdio: "pipe" }));
  }
  assert.equal(calls, 3);
  invalidKey = true;
  await assert.rejects(signer.sign(original, certificate, AbortSignal.timeout(10000), "hello.py"), /Schluesselversion/);
  invalidKey = false; badSignature = true;
  await assert.rejects(signer.sign(original, certificate, AbortSignal.timeout(10000), "hello.py"), /Separate Signatur/);
  badSignature = false; exportable = true;
  await assert.rejects(signer.sign(original, certificate, AbortSignal.timeout(10000), "hello.py"), /Schutzrichtlinie/);
  await assert.rejects(signer.sign(original, certificate, AbortSignal.abort(), "hello.py"));
  await assert.rejects(signer.sign(original, certificate, AbortSignal.timeout(10000), "hello.exe"), /Signaturformat/);
});
