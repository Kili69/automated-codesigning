import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPairSync } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  activeSignatureAlgorithm, isProtectedSigningKey, signatureAlgorithmForKeyType, signatureAlgorithmForPublicKey, signatureAlgorithmIds, signatureAlgorithms,
} from "../src/signing/algorithms.js";

test("signature algorithm registry is the single source for key types and the standalone verifier stays in sync", async () => {
  assert.deepEqual(Object.keys(signatureAlgorithms).sort(), [...signatureAlgorithmIds].sort());
  assert.ok(signatureAlgorithmIds.includes(activeSignatureAlgorithm.id));
  const verifier = await import(pathToFileURL(join(process.cwd(), "scripts", "verify-detached.mjs")).href) as { algorithms: Record<string, unknown> };
  assert.deepEqual(Object.keys(verifier.algorithms).sort(), [...signatureAlgorithmIds].sort());

  assert.equal(signatureAlgorithmForKeyType("RSA")?.id, "RS256");
  assert.equal(signatureAlgorithmForKeyType("RSA-HSM")?.id, "RS256");
  assert.equal(signatureAlgorithmForKeyType("EC"), undefined);
  assert.equal(isProtectedSigningKey({ exportable: false, kty: "RSA" }), true);
  assert.equal(isProtectedSigningKey({ exportable: true, kty: "RSA" }), false);
  assert.equal(isProtectedSigningKey({ exportable: false, kty: "EC" }), false);
  assert.equal(isProtectedSigningKey(undefined), false);

  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
  const weak = generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey;
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
  assert.equal(signatureAlgorithmForPublicKey(rsa)?.id, "RS256");
  assert.equal(signatureAlgorithmForPublicKey(weak), undefined);
  assert.equal(signatureAlgorithmForPublicKey(ec), undefined);
});
