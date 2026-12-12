import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { AuthenticodeSigner } from "../src/signing/authenticode.js";
import { signingCertificateSchema } from "../src/cloud/releases.js";

const [originalPath, signedPath, jobPath, expectation] = process.argv.slice(2);
if (!originalPath || !signedPath || !jobPath) throw new Error("Original, signed file and public certificate required.");
const config = JSON.parse(await readFile(jobPath, "utf8"));
const certificate = signingCertificateSchema.parse(config.certificate);
const original = await readFile(originalPath);
const signed = await readFile(signedPath);
const signer = new AuthenticodeSigner("https://kv-test.vault.azure.net/", {
  async getToken() { throw new Error("Offline verification must not request credentials."); },
});
const filename = basename(signedPath);
const verify = () => signer.verify(original, signed, certificate, AbortSignal.timeout(30000), filename);
if (expectation === "reject") await assert.rejects(verify);
else {
  await verify();
  await assert.rejects(signer.sign(signed, certificate, AbortSignal.timeout(30000), filename), /Bereits signiertes/);
}
