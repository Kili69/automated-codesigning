import { createHash, X509Certificate } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { validateCodeSigning, openssl } from "../cloud/certificates.js";
import { certificateDisplayName } from "../cloud/certificate-names.js";
import { timestampUrlSchema, vaultCertificateIdSchema } from "../admin-models.js";
import { PilotInputError } from "../cloud/service.js";
import { digest, signingCertificateSchema, SigningCertificateError, type ScriptSigner, type SignedArtifact, type SigningCertificate } from "../cloud/releases.js";
import { timestampOutcomeSchema, type TimestampOutcome } from "../release-models.js";
import { requestTimestamp, timestampFailure } from "../cloud/timestamp.js";
import { scannerEnvironment } from "../analysis/process.js";
import { detachedSignatureSchema, verifyDetachedSignature } from "./detached.js";
import { signatureAlgorithmForKeyType, signatureAlgorithmForPublicKey, supportedSigningKeyRequirements, type SignatureAlgorithm } from "./algorithms.js";
import { isPowerShellFileName } from "../models.js";

function certificateAlgorithm(der: string): SignatureAlgorithm {
  const algorithm = signatureAlgorithmForPublicKey(new X509Certificate(Buffer.from(der, "base64")).publicKey);
  if (!algorithm) throw new Error(`Zertifikatsschluessel wird nicht unterstuetzt; erforderlich: ${supportedSigningKeyRequirements()}.`);
  return algorithm;
}

class VaultHttpError extends Error {
  constructor(readonly status: number) { super(`Zertifikatsauswahl: Key Vault HTTP ${status}.`); }
}
const bundleSchema = z.object({
  id: z.url(), kid: z.url(), cer: z.string().min(1), tags: z.record(z.string(), z.string()).optional(),
  attributes: z.object({ enabled: z.boolean() }),
  policy: z.object({ key_props: z.object({ exportable: z.boolean(), kty: z.string() }) }),
});
/**
 * Implements both PowerShell Authenticode and detached signing for other languages.
 * The intent's certificate version stays fixed; current unversioned Vault metadata
 * is rechecked before a new signature to reject rotation or weakened key protection.
 */
export class AuthenticodeSigner implements ScriptSigner {
  private readonly origin: string;
  constructor(uri: string, private readonly credential: TokenCredential, private readonly send: typeof fetch = fetch) {
    if (!/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/$/.test(uri)) throw new Error("Ungueltiger Key Vault.");
    this.origin = new URL(uri).origin;
  }
  private async request(path: string): Promise<unknown> {
    const url = new URL(path, this.origin);
    if (url.origin !== this.origin || !url.pathname.startsWith("/certificates")) throw new Error("Ungueltiger Vault-Folgepfad.");
    url.searchParams.set("api-version", "7.4");
    const token = await this.credential.getToken("https://vault.azure.net/.default");
    if (!token) throw new Error("Vault-Token fehlt.");
    const response = await this.send(url, { headers: { authorization: `Bearer ${token.token}` },
      redirect: "error", signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new VaultHttpError(response.status);
    return response.json();
  }
  /** Evaluates one Vault certificate; returns the signing certificate or the reason why it is unusable. */
  private async candidate(name: string): Promise<SigningCertificate | { reason: string; expired?: string }> {
    const bundle = bundleSchema.parse(await this.request(`/certificates/${name}`));
    if (!bundle.attributes.enabled) return { reason: "deaktiviert" };
    if (bundle.policy.key_props.exportable) return { reason: "Schluessel exportierbar" };
    const algorithm = signatureAlgorithmForKeyType(bundle.policy.key_props.kty);
    if (!algorithm) return { reason: "Schluesseltyp nicht unterstuetzt" };
    const certificate = new X509Certificate(Buffer.from(bundle.cer, "base64"));
    const displayName = certificateDisplayName(name, bundle.tags);
    if (Date.parse(certificate.validTo) <= Date.now()) return { reason: "abgelaufen", expired: new Date(certificate.validTo).toISOString() };
    try { validateCodeSigning(certificate); }
    catch (error) {
      if (!(error instanceof PilotInputError)) throw error;
      console.warn("Nicht signaturfaehiges Zertifikat uebersprungen.", name);
      return { reason: "kein gueltiges Code-Signing-Zertifikat" };
    }
    if (!algorithm.acceptsPublicKey(certificate.publicKey)) return { reason: "Schluessel passt nicht zum Algorithmus" };
    const purpose = (await openssl(["x509", "-inform", "DER", "-noout", "-text"], certificate.raw)).toString("utf8");
    if (!/X509v3 Key Usage:(?: critical)?\r?\n\s+[^\r\n]*Digital Signature/.test(purpose)) return { reason: "ohne Key Usage Digital Signature" };
    for (const [uri, kind] of [[bundle.id, "certificates"], [bundle.kid, "keys"]] as const) {
      const resource = new URL(uri);
      if (resource.origin !== this.origin || !new RegExp(`^/${kind}/${name}/[a-f0-9]{32}$`).test(resource.pathname)
        || resource.search || resource.hash) throw new Error("Zertifikats-/Schluesselversion nicht eindeutig gebunden.");
    }
    return signingCertificateSchema.parse({ name: displayName, certificateId: bundle.id, keyId: bundle.kid,
      der: bundle.cer, thumbprint: digest(certificate.raw).toUpperCase(), expiresAt: new Date(certificate.validTo).toISOString() });
  }
  async selectCertificate(certificateId?: string): Promise<SigningCertificate> {
    if (certificateId !== undefined) {
      const name = vaultCertificateIdSchema.parse(certificateId);
      let result;
      try { result = await this.candidate(name); }
      catch (error) {
        if (error instanceof VaultHttpError && error.status === 404) {
          throw new SigningCertificateError("Das mit der Code-Signing-Requestor-Gruppe verknuepfte Zertifikat ist nicht mehr im Key Vault vorhanden. Signierung abgebrochen; Zertifikat erneuern und die Datei neu einreichen.");
        }
        throw error;
      }
      if ("reason" in result) {
        throw new SigningCertificateError(result.expired
          ? `Das mit der Code-Signing-Requestor-Gruppe verknuepfte Zertifikat ist am ${new Date(result.expired).toLocaleDateString("de-DE", { timeZone: "Europe/Berlin" })} abgelaufen. Signierung abgebrochen; Zertifikat erneuern und die Datei neu einreichen.`
          : `Das mit der Code-Signing-Requestor-Gruppe verknuepfte Zertifikat ist nicht verwendbar (${result.reason}). Signierung abgebrochen; Zertifikat erneuern und die Datei neu einreichen.`);
      }
      return result;
    }
    const candidates: SigningCertificate[] = [];
    let path: string | undefined = "/certificates?maxresults=25";
    const visited = new Set<string>();
    while (path) {
      if (visited.has(path) || visited.size >= 100) throw new Error("Zertifikatsliste unvollstaendig; keine stille Kuerzung.");
      visited.add(path);
      const page = z.object({ value: z.array(z.object({ id: z.url() })), nextLink: z.url().nullish() }).parse(await this.request(path));
      for (const item of page.value) {
        const url = new URL(item.id);
        if (url.origin !== this.origin) throw new Error("Falscher Zertifikats-Vault.");
        const reference = vaultCertificateIdSchema.safeParse(url.pathname.split("/")[2]);
        if (!reference.success) continue;
        const result = await this.candidate(reference.data);
        if (!("reason" in result)) candidates.push(result);
      }
      path = page.nextLink ?? undefined;
    }
    candidates.sort((a, b) => Date.parse(b.expiresAt) - Date.parse(a.expiresAt)
      || (a.certificateId < b.certificateId ? -1 : a.certificateId > b.certificateId ? 1 : 0));
    if (!candidates[0]) throw new Error(`Kein aktives, gueltiges, nicht exportierbares Code-Signing-Zertifikat (${supportedSigningKeyRequirements()}) vorhanden.`);
    return candidates[0];
  }
  private async confirmCertificate(certificate: SigningCertificate): Promise<SignatureAlgorithm> {
      // Vault returns the protection policy only with an unversioned certificate read.
      const path = new URL(certificate.certificateId).pathname;
      const current = bundleSchema.parse(await this.request(path.slice(0, path.lastIndexOf("/"))));
      const algorithm = signatureAlgorithmForKeyType(current.policy.key_props.kty);
      if (!current.attributes.enabled || current.policy.key_props.exportable || !algorithm
        || current.id !== certificate.certificateId
        || current.kid !== certificate.keyId || !Buffer.from(current.cer, "base64").equals(Buffer.from(certificate.der, "base64"))
        || certificateAlgorithm(current.cer) !== algorithm) {
        throw new Error("Zertifikatsversion oder Schutzrichtlinie hat sich geaendert.");
      }
      validateCodeSigning(new X509Certificate(Buffer.from(current.cer, "base64")));
      return algorithm;
  }
  private async run(original: Buffer, signed: Buffer | undefined, certificate: SigningCertificate, signal: AbortSignal,
    filename: string, timestampUrl?: string): Promise<{ bytes: Buffer; timestamp?: TimestampOutcome }> {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(original);
    if (/# SIG # (?:Begin|End) signature block/i.test(text) || text.includes("\0")) throw new Error("Bereits signiertes oder mehrdeutiges Original abgelehnt.");
    const algorithm = signed ? certificateAlgorithm(certificate.der) : await this.confirmCertificate(certificate);
    if (!algorithm.authenticodeHash) throw new Error(`Authenticode unterstuetzt den Signaturalgorithmus ${algorithm.id} nicht.`);
    const authority = !signed && timestampUrl !== undefined ? timestampUrlSchema.parse(timestampUrl) : undefined;
    const directory = await mkdtemp(join(tmpdir(), "codesigning-"));
    try {
      const file = join(directory, `script${extname(filename).toLowerCase()}`);
      const job = join(directory, "job.json");
      const outcome = join(directory, "timestamp.json");
      await writeFile(file, signed ?? original, { mode: 0o600 });
      await writeFile(job, JSON.stringify({ file, mode: signed ? "verify" : "sign", hashAlgorithm: algorithm.authenticodeHash, certificate,
        ...(authority ? { timestampServer: authority, timestampResult: outcome } : {}) }), { mode: 0o600 });
      const env = scannerEnvironment();
      for (const key of ["AZURE_CLIENT_ID", "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "MSI_ENDPOINT", "MSI_SECRET"]) {
        if (process.env[key] !== undefined) env[key] = process.env[key];
      }
      await new Promise<void>((resolve, reject) => {
        execFile(process.env.POWERSHELL_PATH ?? "pwsh", ["-NoLogo", "-NoProfile", "-NonInteractive",
          "-File", join(process.cwd(), "worker", "signing", "sign.ps1"), "-Job", job],
        { env, windowsHide: true, timeout: 120000, maxBuffer: 65536, signal }, error => {
          if (error) reject(new Error("Authenticode-Signierung/Pruefung fehlgeschlagen; Modul, Identitaet, Zertifikat und Vault-Zugriff pruefen."));
          else resolve();
        });
      });
      const result = await readFile(file);
      if (!result.subarray(0, original.length).equals(original)) throw new Error("Signaturprozess hat die autorisierten Originalbytes veraendert.");
      const suffix = result.subarray(original.length).toString("utf8");
      if (!/^\r?\n# SIG # Begin signature block\r?\n(?:# [A-Za-z0-9+/=]+\r?\n)+# SIG # End signature block(?:\r?\n)?$/.test(suffix)) {
        throw new Error("Signierte Datei enthaelt unerwartete Inhalte ausserhalb des Signaturblocks.");
      }
      if (!authority) return { bytes: result };
      // sign.ps1 reports whether the counter signature was added or the file was signed without it.
      let timestamp: TimestampOutcome;
      try {
        const report = z.object({ status: z.enum(["GRANTED", "FAILED"]), time: z.string().optional(), error: z.string().optional() })
          .parse(JSON.parse(await readFile(outcome, "utf8")));
        const time = report.time ? new Date(report.time) : undefined;
        timestamp = report.status === "GRANTED"
          ? { status: "GRANTED", authority, ...(time && !Number.isNaN(time.getTime()) ? { time: time.toISOString() } : {}) }
          : { status: "FAILED", authority, error: (report.error?.trim() || "Zeitstempelserver hat keinen Zeitstempel geliefert.").slice(0, 500) };
      } catch { timestamp = { status: "FAILED", authority, error: "Ergebnis des Zeitstempels konnte nicht bestaetigt werden." }; }
      return { bytes: result, timestamp: timestampOutcomeSchema.parse(timestamp) };
    } finally { await rm(directory, { recursive: true, force: true }); }
  }
  async sign(original: Buffer, certificate: SigningCertificate, signal: AbortSignal, filename = "script.ps1",
    timestampUrl?: string): Promise<SignedArtifact> {
    if (isPowerShellFileName(filename)) {
      const output = await this.run(original, undefined, certificate, signal, filename, timestampUrl);
      return output.timestamp ? output : output.bytes;
    }
    if (!/\.(py|java|js)$/i.test(filename)) throw new Error("Nicht unterstuetztes Signaturformat.");
    signal.throwIfAborted();
    const algorithm = await this.confirmCertificate(certificate);
    const key = new URL(certificate.keyId);
    if (key.origin !== this.origin || !/^\/keys\/[a-zA-Z0-9-]+\/[a-f0-9]{32}$/.test(key.pathname) || key.search || key.hash) {
      throw new Error("Ungueltige gebundene Schluesselversion.");
    }
    key.pathname += "/sign";
    key.searchParams.set("api-version", "7.4");
    const token = await this.credential.getToken("https://vault.azure.net/.default");
    if (!token) throw new Error("Vault-Token fehlt.");
    const response = await this.send(key, {
      method: "POST", headers: { authorization: `Bearer ${token.token}`, "content-type": "application/json" },
      body: JSON.stringify({ alg: algorithm.id, value: algorithm.keyVaultSignInput(original).toString("base64url") }),
      redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
    });
    if (!response.ok) throw new Error(`Separate Signierung: Key Vault HTTP ${response.status}.`);
    const result = z.object({ kid: z.url(), value: z.string().regex(/^[A-Za-z0-9_-]+$/).max(16384) }).parse(await response.json());
    if (result.kid !== certificate.keyId) throw new Error("Signatur stammt von einer anderen Schluesselversion.");
    const signatureBase64 = Buffer.from(result.value, "base64url").toString("base64");
    let timestamp: TimestampOutcome | undefined;
    let stampToken: { authority: string; time: string; token: string } | undefined;
    if (timestampUrl !== undefined) {
      const authority = timestampUrlSchema.parse(timestampUrl);
      try {
        const stamp = await requestTimestamp(authority, createHash("sha256").update(Buffer.from(signatureBase64, "base64")).digest(), this.send,
          AbortSignal.any([signal, AbortSignal.timeout(15000)]));
        stampToken = { authority, time: stamp.time, token: stamp.token.toString("base64") };
        timestamp = { status: "GRANTED", authority, time: stamp.time };
      } catch (error) {
        signal.throwIfAborted();
        timestamp = timestampFailure(authority, error);
      }
    }
    const artifact = Buffer.from(JSON.stringify(detachedSignatureSchema.parse({
      format: "codesigning-detached-v1", algorithm: algorithm.id, sourceSha256: digest(original),
      certificateDer: certificate.der, certificateSha256: certificate.thumbprint,
      signature: signatureBase64, ...(stampToken ? { timestamp: stampToken } : {}),
    })));
    verifyDetachedSignature(original, artifact, certificate);
    return timestamp ? { bytes: artifact, timestamp } : artifact;
  }
  async verify(original: Buffer, signed: Buffer, certificate: SigningCertificate, signal: AbortSignal, filename = "script.ps1"): Promise<void> {
    signal.throwIfAborted();
    if (isPowerShellFileName(filename)) await this.run(original, signed, certificate, signal, filename);
    else if (/\.(py|java|js)$/i.test(filename)) verifyDetachedSignature(original, signed, certificate);
    else throw new Error("Nicht unterstuetztes Signaturformat.");
  }
}
