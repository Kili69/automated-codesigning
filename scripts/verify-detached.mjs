/**
 * verify-detached.mjs - verifies a detached Yeti code signer signature (.sig.json).
 *
 * Purpose
 *   Python, Java and JavaScript files are not modified when signed. The signing service delivers the
 *   unchanged original plus a separate signature file `<file>.sig.json` (format codesigning-detached-v1).
 *   Recipients use this script to confirm, before using a file, that
 *     1. the file is byte-for-byte the approved original (SHA-256 and signature over the exact bytes),
 *     2. it was signed with the expected code signing certificate (SHA-256 fingerprint that the
 *        recipient obtained through a trusted channel, e.g. from the administrator),
 *     3. an optional RFC 3161 time stamp belongs to exactly this signature.
 *
 * Usage
 *   node scripts/verify-detached.mjs <original file> <signature file> <trusted certificate SHA-256>
 *   Example:
 *     node scripts/verify-detached.mjs tool.py tool.py.sig.json 3F7A...C21B   (64 hex characters)
 *   Exit code 0 = valid; 1 = invalid or error (message on stderr).
 *
 * Not checked (by design, see README "Security and limitations")
 *   - certificate chain, validity period and revocation (CRL/OCSP) of the signing certificate;
 *     trust is anchored solely in the fingerprint passed on the command line,
 *   - the trust chain of the time-stamp authority (only the link between time stamp and signature),
 *   - whether the code is safe to run; a valid signature only proves origin and integrity.
 *
 * Design
 *   The script deliberately has no dependencies beyond Node.js so that it can be handed to
 *   recipients on its own. Its algorithm list is a standalone copy of src/signing/algorithms.ts;
 *   test/algorithms.test.ts fails if the two lists diverge.
 *
 * AUTHOR        Andreas Lucas
 * OWNER         Andreas Lucas
 * CREATED       2026-11-10
 * LASTMODIFIED  2026-11-11
 * REQUIREMENTS  Node.js 24 or later; no npm packages, no network access.
 */
import { readFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { createHash, verify, X509Certificate } from "node:crypto";

// Standalone copy of the verification rules in src/signing/algorithms.ts; a test keeps both lists in sync.
// Entries must never be removed: older signature files stay verifiable only while their algorithm is listed.
export const algorithms = {
  RS256: {
    acceptsPublicKey: key => key.asymmetricKeyType === "rsa" && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048,
    verify: (original, key, signature) => verify("RSA-SHA256", original, key, signature),
  },
};

/**
 * Verifies a detached signature against the original bytes and a trusted certificate fingerprint.
 * @param {Buffer} original Content of the original file.
 * @param {Buffer} artifact Content of the .sig.json file.
 * @param {string} trustedThumbprint Expected SHA-256 fingerprint of the signing certificate (64 hex characters).
 * @returns {{ thumbprint: string, timestamp?: { time: string, authority: string } }}
 * @throws {Error} If anything does not match; the message names the reason in general terms only.
 */
function verifyDetached(original, artifact, trustedThumbprint) {
  if (!/^[a-fA-F0-9]{64}$/.test(trustedThumbprint)) throw new Error("A trusted SHA-256 certificate fingerprint is required (64 hex characters).");
  // Structural check of the signature file before any cryptographic work.
  const data = JSON.parse(artifact.toString("utf8"));
  if (!data || typeof data !== "object" || Array.isArray(data) || data.format !== "codesigning-detached-v1"
    || typeof data.certificateDer !== "string" || typeof data.signature !== "string"
    || typeof data.certificateSha256 !== "string" || typeof data.sourceSha256 !== "string") {
    throw new Error("Invalid signature file format.");
  }
  // Object.hasOwn prevents names such as "__proto__" or "toString" from being treated as algorithms.
  const algorithm = Object.hasOwn(algorithms, data.algorithm) ? algorithms[data.algorithm] : undefined;
  if (!algorithm) throw new Error(`Signature algorithm ${String(data.algorithm)} is not supported by this verifier; use the current version.`);
  const certificate = new X509Certificate(Buffer.from(data.certificateDer, "base64"));
  const thumbprint = createHash("sha256").update(certificate.raw).digest("hex").toUpperCase();
  // All conditions in one check, so the error does not reveal which part failed:
  // embedded certificate = trusted certificate, key type/size allowed, file hash and signature match.
  if (thumbprint !== trustedThumbprint.toUpperCase() || data.certificateSha256 !== thumbprint
    || !algorithm.acceptsPublicKey(certificate.publicKey)
    || data.sourceSha256 !== createHash("sha256").update(original).digest("hex")
    || !algorithm.verify(original, certificate.publicKey, Buffer.from(data.signature, "base64"))) {
    throw new Error("Invalid signature: file, signature or certificate do not match.");
  }
  let timestamp;
  if (data.timestamp !== undefined) {
    const stamp = data.timestamp;
    if (!stamp || typeof stamp !== "object" || typeof stamp.token !== "string" || typeof stamp.time !== "string" || typeof stamp.authority !== "string"
      || Number.isNaN(Date.parse(stamp.time))) throw new Error("Invalid time stamp in the signature file.");
    // The RFC 3161 token must contain the SHA-256 of the signature bytes (its message imprint);
    // otherwise the time stamp could have been copied from another signature.
    const imprint = createHash("sha256").update(Buffer.from(data.signature, "base64")).digest();
    if (!Buffer.from(stamp.token, "base64").includes(imprint)) throw new Error("The time stamp does not belong to this signature.");
    timestamp = { time: stamp.time, authority: stamp.authority };
  }
  return { thumbprint, timestamp };
}

// Command-line entry point; skipped when the file is imported (test/algorithms.test.ts imports `algorithms`).
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  try {
    const [source, signature, thumbprint] = process.argv.slice(2);
    if (!source || !signature || !thumbprint || process.argv.length !== 5) {
      throw new Error("Usage: node scripts/verify-detached.mjs <original file> <signature file> <trusted certificate SHA-256>");
    }
    const [original, artifact] = await Promise.all([readFile(source), readFile(signature)]);
    const { timestamp } = verifyDetached(original, artifact, thumbprint);
    console.log("Signature valid; original bytes unchanged. No security guarantee for the code; no certificate chain or revocation check.");
    console.log(timestamp
      ? `Time stamp of ${new Date(timestamp.time).toISOString()} (${timestamp.authority}); link to the signature verified, trust chain of the time-stamp authority not verified.`
      : "No time stamp: the signature is only valid until the certificate expires.");
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Signature verification failed.");
    process.exitCode = 1;
  }
}
