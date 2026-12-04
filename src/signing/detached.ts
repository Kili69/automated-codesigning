import { createHash, X509Certificate } from "node:crypto";
import { z } from "zod";
import { signatureAlgorithmIds, signatureAlgorithms } from "./algorithms.js";
import { timestampUrlSchema } from "../admin-models.js";

/** RFC 3161 time-stamp token over SHA-256 of the signature bytes (like an Authenticode counter signature). */
export const detachedTimestampSchema = z.object({
  authority: timestampUrlSchema,
  time: z.iso.datetime(),
  token: z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/).max(65536),
}).strict();
export const detachedSignatureSchema = z.object({
  format: z.literal("codesigning-detached-v1"),
  algorithm: z.enum(signatureAlgorithmIds),
  sourceSha256: z.string().regex(/^[a-f0-9]{64}$/),
  certificateDer: z.string().min(1).max(32768),
  certificateSha256: z.string().regex(/^[A-F0-9]{64}$/),
  signature: z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/).max(16384),
  timestamp: detachedTimestampSchema.optional(),
}).strict();
/** The token must carry the signature's SHA-256 as message imprint; the TSA chain itself is not validated here. */
export function timestampMatchesSignature(signatureBase64: string, tokenBase64: string): boolean {
  const imprint = createHash("sha256").update(Buffer.from(signatureBase64, "base64")).digest();
  return Buffer.from(tokenBase64, "base64").includes(imprint);
}
export function verifyDetachedSignature(original: Buffer, artifact: Buffer, certificate: { der: string; thumbprint: string }): void {
  const envelope = detachedSignatureSchema.parse(JSON.parse(artifact.toString("utf8")));
  const algorithm = signatureAlgorithms[envelope.algorithm];
  const der = Buffer.from(envelope.certificateDer, "base64");
  const x509 = new X509Certificate(der);
  if (!der.equals(Buffer.from(certificate.der, "base64"))
    || createHash("sha256").update(der).digest("hex").toUpperCase() !== certificate.thumbprint
    || envelope.certificateSha256 !== certificate.thumbprint || !algorithm.acceptsPublicKey(x509.publicKey)
    || envelope.sourceSha256 !== createHash("sha256").update(original).digest("hex")
    || !algorithm.verify(original, x509.publicKey, Buffer.from(envelope.signature, "base64"))
    || (envelope.timestamp && !timestampMatchesSignature(envelope.signature, envelope.timestamp.token))) {
    throw new Error("Separate Signatur stimmt nicht mit Original und freigegebenem Zertifikat ueberein.");
  }
}
