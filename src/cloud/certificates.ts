import { X509Certificate, createPublicKey } from "node:crypto";
import { spawn } from "node:child_process";
import { Writable } from "node:stream";
import { existsSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { certificateNameSchema, certificateRequestSchema, vaultCertificateIdSchema, type CertificateRequest, type CertificateView } from "../admin-models.js";
import { scannerEnvironment } from "../analysis/process.js";
import { PilotInputError, PilotNotFoundError } from "./service.js";
import { AdminConflictError } from "./access-policy.js";
import { certificateDisplayName, certificateNameTag, vaultCertificateName } from "./certificate-names.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { activeSignatureAlgorithm, isProtectedSigningKey, signatureAlgorithmForPublicKey, supportedSigningKeyRequirements } from "../signing/algorithms.js";

const CODE_SIGNING = "1.3.6.1.5.5.7.3.3";
const MAX_CERTIFICATE_BYTES = 512000;
const bundleSchema = z.object({
  id: z.string().optional(),
  tags: z.record(z.string(), z.string()).optional(),
  cer: z.string().optional(), attributes: z.object({ enabled: z.boolean().optional() }).optional(),
  policy: z.object({ key_props: z.object({ exportable: z.boolean(), kty: z.string() }) }).optional(),
});
const operationSchema = z.object({ csr: z.string().optional(), status: z.string() });

/**
 * Run bounded certificate inspection with source/password on pipes, never arguments.
 * Only recognized diagnostics become public errors; arbitrary stderr can echo secrets.
 */
export async function openssl(args: string[], input: Buffer, password = ""): Promise<Buffer> {
  const executable = process.env.OPENSSL_PATH || "openssl";
  const passwordChannel = args.includes("fd:3");
  const windowsPassword = process.platform === "win32" && passwordChannel;
  if (passwordChannel && (password.length > 1024 || /[\r\n\0]/.test(password))) throw new PilotInputError("Ungueltiges PFX-Passwortformat.");
  if (windowsPassword && (!isAbsolute(executable) || !existsSync(join(dirname(executable), "bash.exe")))) {
    throw new AdministrationUnavailableError("Windows-PFX-Pruefung erfordert OPENSSL_PATH zur Git-for-Windows-Installation mit benachbarter bash.exe.");
  }
  const environment = scannerEnvironment();
  // Windows does not map extra Node pipes to CRT fd 3; Git Bash supplies that anonymous pipe.
  const passwordScript = 'IFS= read -r password || exit 1; executable=$(cygpath -u "$1") || exit 1; shift; exec "$executable" "$@" 3< <(printf "%s\\n" "$password")';
  if (windowsPassword) environment.PATH = `${dirname(executable)};${environment.PATH ?? ""}`;
  return new Promise((resolve, reject) => {
    const child = spawn(windowsPassword ? join(dirname(executable), "bash.exe") : executable,
      windowsPassword ? ["--noprofile", "--norc", "-c", passwordScript, "openssl-password-channel", executable, ...args] : args, {
      stdio: passwordChannel && !windowsPassword ? ["pipe", "pipe", "pipe", "pipe"] : ["pipe", "pipe", "pipe"],
      windowsHide: true, env: environment,
    });
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    let incorrectPassword = false;
    let diagnosticTail = "";
    const timer = setTimeout(() => fail(new AdministrationUnavailableError("OpenSSL-Zeitlimit bei der Zertifikatspruefung ueberschritten.")), 10000);
    function fail(error: Error) {
      if (settled) return;
      settled = true; clearTimeout(timer); child.kill("SIGKILL"); reject(error);
    }
    child.on("error", () => fail(new AdministrationUnavailableError("OpenSSL ist auf dem Server fuer die Zertifikatspruefung nicht verfuegbar.")));
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_CERTIFICATE_BYTES) fail(new PilotInputError("Zertifikatsausgabe zu gross."));
      else chunks.push(chunk);
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      const diagnostic = diagnosticTail + chunk;
      if (passwordChannel && /Mac verify error: invalid password/i.test(diagnostic)) incorrectPassword = true;
      diagnosticTail = diagnostic.slice(-64);
    });
    child.stdin.on("error", () => fail(new PilotInputError("Zertifikatsdatei konnte nicht geprueft werden.")));
    if (windowsPassword) {
      const bytes = Buffer.from(`${password}\n`, "utf8");
      child.stdin.write(bytes, () => bytes.fill(0));
    } else if (passwordChannel) {
      const pass = child.stdio[3];
      if (!(pass instanceof Writable)) { fail(new AdministrationUnavailableError("Sicherer OpenSSL-Passwortkanal fehlt auf dem Server.")); return; }
      pass.on("error", () => fail(new PilotInputError("PFX-Passwort konnte nicht verarbeitet werden.")));
      const bytes = Buffer.from(`${password}\n`, "utf8");
      pass.end(bytes, () => bytes.fill(0));
    }
    child.stdin.end(input);
    child.on("close", code => {
      if (settled) return;
      if (code !== 0) {
        fail(new PilotInputError(incorrectPassword ? "Falsches Passwort"
          : "Zertifikat oder PFX-Passwort ungueltig. Moderne PKCS#12-Verschluesselung verwenden."));
        return;
      }
      settled = true; clearTimeout(timer); resolve(Buffer.concat(chunks));
    });
  });
}

export function publicCertificates(input: Buffer): X509Certificate[] {
  if (!input.length || input.length > MAX_CERTIFICATE_BYTES) throw new PilotInputError("Zertifikatsdatei muss 1 bis 512000 Bytes enthalten.");
  const text = input.toString("utf8");
  if (/PRIVATE KEY|CERTIFICATE REQUEST/.test(text)) throw new PilotInputError("Hier ist nur die oeffentliche Zertifikatsantwort erlaubt.");
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (blocks && blocks.length > 10) throw new PilotInputError("Maximal zehn Zertifikate je Kette.");
  try { return (blocks ?? [input]).map(value => new X509Certificate(value)); }
  catch { throw new PilotInputError("Ungueltige PEM-/DER-Zertifikatsdatei; kein PKCS#7/P7B."); }
}
export function validateCodeSigning(certificate: X509Certificate, now = Date.now()): void {
  if (certificate.ca || !certificate.keyUsage?.includes(CODE_SIGNING)
    || !signatureAlgorithmForPublicKey(certificate.publicKey)
    || Date.parse(certificate.validFrom) > now || Date.parse(certificate.validTo) <= now) {
    throw new PilotInputError(`Erforderlich: gueltiges Code-Signing-Endzertifikat (${supportedSigningKeyRequirements()}, Code-Signing-EKU, kein CA-Zertifikat).`);
  }
}
export function leafCertificate(chain: X509Certificate[]): X509Certificate {
  const leaves = chain.filter(certificate => !certificate.ca);
  if (leaves.length !== 1) throw new PilotInputError("Genau ein Code-Signing-Endzertifikat erforderlich.");
  const leaf = leaves[0]!;
  validateCodeSigning(leaf);
  return leaf;
}
export async function validatePfx(bytes: Buffer, password: string): Promise<X509Certificate> {
  if (!bytes.length || bytes.length > MAX_CERTIFICATE_BYTES) throw new PilotInputError("Zertifikatsdatei muss 1 bis 512000 Bytes enthalten.");
  return leafCertificate(publicCertificates(await openssl(["pkcs12", "-nokeys", "-passin", "fd:3"], bytes, password)));
}

export interface CertificateExpiry { name: string; expiresAt: string }
export interface CertificateManager {
  isReady(): Promise<boolean>;
  list(): Promise<CertificateView[]>;
  /** Display name and expiry of the current certificate version; undefined when absent or still pending. */
  expiry(name: string): Promise<CertificateExpiry | undefined>;
  create(input: CertificateRequest, verify?: () => Promise<void>): Promise<void>;
  csr(name: string): Promise<string>;
  importPfx(name: string, bytes: Buffer, password: string, verify?: () => Promise<void>): Promise<CertificateView>;
  merge(name: string, bytes: Buffer, verify?: () => Promise<void>): Promise<CertificateView>;
  remove(name: string, verify?: () => Promise<void>): Promise<void>;
}

export class KeyVaultCertificates implements CertificateManager {
  private readonly origin: string;
  constructor(uri: string, private readonly credential: TokenCredential, private readonly send: typeof fetch = fetch) {
    const url = new URL(uri);
    if (url.protocol !== "https:" || !/^[a-z0-9-]{3,24}\.vault\.azure\.net$/.test(url.hostname)
      || url.username || url.password || url.search || url.hash || url.port || url.pathname !== "/") throw new Error("Ungueltiger Key-Vault-Endpunkt.");
    this.origin = url.origin;
  }
  async isReady(): Promise<boolean> {
    await openssl(["version"], Buffer.alloc(0));
    z.object({ value: z.array(z.object({ id: z.string() })) }).parse(await this.request("/certificates?maxresults=1"));
    return true;
  }
  private async request(path: string, method = "GET", body?: unknown): Promise<unknown> {
    const url = new URL(path, this.origin);
    if (url.origin !== this.origin || !/^\/(?:certificates|deletedcertificates)(?:\/|$)/.test(url.pathname)
      || url.username || url.password || url.hash) throw new Error("Ungueltiger Key-Vault-Link.");
    url.searchParams.set("api-version", "7.4");
    const signal = AbortSignal.timeout(20000);
    let response: Response;
    try {
      const token = await this.credential.getToken("https://vault.azure.net/.default", { abortSignal: signal });
      if (!token) throw new AdministrationUnavailableError("Key-Vault-Authentifizierung der Web-App nicht verfuegbar.");
      response = await this.send(url, {
        method, signal, redirect: "error", headers: { Authorization: `Bearer ${token.token}`, "Content-Type": "application/json" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch (error) {
      if (error instanceof AdministrationUnavailableError) throw error;
      throw new AdministrationUnavailableError("Key-Vault-Anfrage konnte nicht abgeschlossen werden. Identitaet, privates Netzwerk und Zeitlimit pruefen; Status vor erneutem Versuch neu laden.");
    }
    if (response.status === 404) throw new PilotNotFoundError("Zertifikat oder Request nicht gefunden.");
    if (response.status === 409) throw new AdminConflictError("Zertifikatsname belegt oder Vorgang bereits aktiv. Auch Soft-Delete-Namen bleiben gesperrt.");
    if (response.status === 400) throw new PilotInputError("Key Vault hat die Zertifikatsdaten abgelehnt. Format, Passwort und Request-Zuordnung pruefen.");
    if (!response.ok) throw new AdministrationUnavailableError(
      `Key-Vault-Vorgang ${method} fehlgeschlagen (HTTP ${response.status}). ${response.status === 403
        ? "Vault-Berechtigungen und privates Netzwerk der Web-App pruefen." : "Status vor erneutem Versuch neu laden; kein bestaetigter Erfolg."}`);
    if (response.status === 204) return {};
    try { return await response.json(); }
    catch { throw new Error("Key Vault lieferte keine gueltige JSON-Antwort."); }
  }
  private path(name: string) { return `/certificates/${vaultCertificateName(name)}`; }
  private async free(name: string): Promise<void> {
    for (const path of [this.path(name), `${this.path(name)}/pending`, `/deletedcertificates/${vaultCertificateName(name)}`]) {
      try { await this.request(path); }
      catch (error) { if (error instanceof PilotNotFoundError) continue; throw error; }
      throw new AdminConflictError("Zertifikatsname bereits vorhanden, ausstehend oder wiederherstellbar. Anderen Namen verwenden.");
    }
  }
  private policy(input?: CertificateRequest, importedKeySize?: number) {
    const subject = input ? [
      ["CN", input.commonName], ["O", input.organization], ["OU", input.organizationalUnit],
      ["L", input.locality], ["ST", input.state], ["C", input.country],
    ].filter((entry): entry is [string, string] => typeof entry[1] === "string")
      .map(([key, value]) => `${key}="${value}"`).join(",") : undefined;
    return {
      key_props: { exportable: false, kty: activeSignatureAlgorithm.keyVaultCreateKeyType, key_size: input?.keySize ?? importedKeySize ?? 3072, reuse_key: false },
      secret_props: { contentType: "application/x-pkcs12" },
      ...(input ? { issuer: { name: "Unknown" }, x509_props: {
        subject, ekus: [CODE_SIGNING], key_usage: ["digitalSignature"], validity_months: input.validityMonths,
      } } : {}),
    };
  }
  async list(): Promise<CertificateView[]> {
    const result: CertificateView[] = [];
    let next: string | undefined = "/certificates?includePending=true&maxresults=25";
    const seen = new Set<string>();
    while (next) {
      if (seen.has(next) || seen.size >= 40) throw new Error("Zertifikatsliste ist zyklisch oder zu gross.");
      seen.add(next);
      const page = z.object({ value: z.array(z.object({ id: z.string(), tags: z.record(z.string(), z.string()).optional() })).max(25), nextLink: z.string().nullable().optional() })
        .parse(await this.request(next));
      for (const entry of page.value) {
        const url = new URL(entry.id);
        const name = url.pathname.split("/")[2];
        if (url.origin !== this.origin || !name || url.pathname !== `/certificates/${name}`) throw new Error("Ungueltige Zertifikatsreferenz.");
        if (!name.startsWith("cs-")) continue;
        result.push(await this.view(vaultCertificateIdSchema.parse(name), entry.tags));
      }
      next = page.nextLink ?? undefined;
      if (next && new URL(next).pathname !== "/certificates") throw new Error("Ungueltige Zertifikatspaginierung.");
    }
    return result;
  }
  async expiry(name: string): Promise<CertificateExpiry | undefined> {
    const id = vaultCertificateName(name);
    let bundle;
    try { bundle = bundleSchema.parse(await this.request(this.path(id))); }
    catch (error) { if (error instanceof PilotNotFoundError) return undefined; throw error; }
    if (!bundle.cer) return undefined;
    const certificate = new X509Certificate(Buffer.from(bundle.cer, "base64url"));
    return { name: certificateDisplayName(id, bundle.tags), expiresAt: new Date(certificate.validTo).toISOString() };
  }
  private async view(id: string, tags?: Record<string, string>): Promise<CertificateView> {
    let bundle;
    try { bundle = bundleSchema.parse(await this.request(this.path(id))); }
    catch (error) {
      if (!(error instanceof PilotNotFoundError)) throw error;
      const operation = operationSchema.parse(await this.request(`${this.path(id)}/pending`));
      if (!["inProgress", "completed", "failed", "canceled"].includes(operation.status)) throw new Error("Unbekannter Key-Vault-Requeststatus.");
      const policy = bundleSchema.parse({ policy: await this.request(`${this.path(id)}/policy`) }).policy;
      const protectedKey = isProtectedSigningKey(policy?.key_props);
      return { name: certificateDisplayName(id, tags), state: operation.status !== "inProgress" ? "FAILED" : protectedKey ? "PENDING" : "UNSAFE",
        subject: "", expiresAt: null, thumbprint: "", protected: protectedKey };
    }
    const name = certificateDisplayName(id, { ...tags, ...bundle.tags });
    if (!bundle.cer) {
      const protectedKey = isProtectedSigningKey(bundle.policy?.key_props);
      return { name, state: protectedKey ? "PENDING" : "UNSAFE", subject: "", expiresAt: null, thumbprint: "", protected: protectedKey };
    }
    const certificate = new X509Certificate(Buffer.from(bundle.cer, "base64url"));
    const protectedKey = isProtectedSigningKey(bundle.policy?.key_props);
    let eligible = true;
    try { validateCodeSigning(certificate); }
    catch (error) { if (!(error instanceof PilotInputError)) throw error; eligible = false; }
    return { name, state: !protectedKey || !eligible ? "UNSAFE" : bundle.attributes?.enabled ? "READY" : "DISABLED",
      subject: certificate.subject, expiresAt: new Date(certificate.validTo).toISOString(),
      thumbprint: certificate.fingerprint256, protected: protectedKey };
  }
  async create(value: CertificateRequest, verify?: () => Promise<void>): Promise<void> {
    const input = certificateRequestSchema.parse(value);
    await this.free(input.name);
    await verify?.();
    const operation = operationSchema.parse(await this.request(`${this.path(input.name)}/create`, "POST", {
      policy: this.policy(input), attributes: { enabled: false }, tags: { workload: "codesigning", [certificateNameTag]: input.name },
    }));
    if (operation.status !== "inProgress") throw new Error("Key Vault hat keinen ausstehenden Zertifikatsrequest bestaetigt. Status neu laden.");
  }
  async csr(name: string): Promise<string> {
    const operation = operationSchema.parse(await this.request(`${this.path(name)}/pending`));
    if (operation.status !== "inProgress" || !operation.csr) throw new AdminConflictError("Kein ausstehender CSR verfuegbar. Liste aktualisieren.");
    const bytes = Buffer.from(operation.csr, "base64url");
    if (!bytes.length || bytes.length > 16384) throw new Error("Ungueltiger CSR von Key Vault.");
    return `-----BEGIN CERTIFICATE REQUEST-----\n${bytes.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
  }
  private async activate(name: string, expected: X509Certificate, verify?: () => Promise<void>): Promise<CertificateView> {
    const bundle = bundleSchema.parse(await this.request(this.path(name)));
    if (!bundle.cer || !isProtectedSigningKey(bundle.policy?.key_props)
      || !new X509Certificate(Buffer.from(bundle.cer, "base64url")).raw.equals(expected.raw)
      || certificateDisplayName(vaultCertificateName(name), bundle.tags) !== name) {
      throw new AdministrationUnavailableError("Zertifikat bleibt deaktiviert: Import oder nicht exportierbarer Schluessel nicht bestaetigt. Status neu laden, nicht blind erneut importieren.");
    }
    const version = bundle.id ? new URL(bundle.id) : undefined;
    if (!version || version.origin !== this.origin || version.search || version.hash || version.username || version.password
      || !new RegExp(`^${this.path(name)}/[a-zA-Z0-9-]{1,64}$`).test(version.pathname)) {
      throw new AdministrationUnavailableError("Zertifikat bleibt deaktiviert: Key-Vault-Version nicht bestaetigt. Status neu laden, nicht blind erneut importieren.");
    }
    await verify?.();
    await this.request(version.pathname, "PATCH", { attributes: { enabled: true } });
    return this.view(vaultCertificateName(name));
  }
  async importPfx(name: string, bytes: Buffer, password: string, verify?: () => Promise<void>): Promise<CertificateView> {
    name = certificateNameSchema.parse(name);
    await this.free(name);
    const leaf = await validatePfx(bytes, password);
    await verify?.();
    await this.request(`${this.path(name)}/import`, "POST", {
      value: bytes.toString("base64"), pwd: password, policy: this.policy(undefined, leaf.publicKey.asymmetricKeyDetails?.modulusLength),
      attributes: { enabled: false }, tags: { workload: "codesigning", [certificateNameTag]: name },
    });
    return this.activate(name, leaf, verify);
  }
  async merge(name: string, bytes: Buffer, verify?: () => Promise<void>): Promise<CertificateView> {
    const chain = publicCertificates(bytes);
    const leaf = leafCertificate(chain);
    const csr = await this.csr(name);
    const publicKey = createPublicKey(await openssl(["req", "-pubkey", "-noout"], Buffer.from(csr)));
    if (!publicKey.export({ type: "spki", format: "der" }).equals(leaf.publicKey.export({ type: "spki", format: "der" }))) {
      throw new PilotInputError("Zertifikatsantwort gehoert nicht zum privaten Schluessel dieses Requests.");
    }
    await verify?.();
    await this.request(`${this.path(name)}/pending/merge`, "POST", {
      x5c: [leaf, ...chain.filter(certificate => certificate !== leaf)].map(certificate => certificate.raw.toString("base64")),
      attributes: { enabled: false },
    });
    return this.activate(name, leaf, verify);
  }
  async remove(name: string, verify?: () => Promise<void>): Promise<void> {
    await verify?.();
    await this.request(this.path(name), "DELETE");
  }
}
