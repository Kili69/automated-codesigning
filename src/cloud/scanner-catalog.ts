import { z } from "zod";
import { scannerVersionSchema, type ScannerName, type ScannerLatest } from "../scanner-models.js";
import { AdministrationUnavailableError } from "./admin-errors.js";

export interface ScannerRelease extends ScannerLatest { sha256?: string | undefined }
const githubRelease = z.object({ tag_name: z.string().max(64), prerelease: z.literal(false), draft: z.literal(false) });
export async function scannerResponseText(response: Response, limit = 1_000_000): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      size += item.value.byteLength;
      if (size > limit) throw new AdministrationUnavailableError("Scanner-Antwort ueberschreitet das Antwortlimit.");
      chunks.push(item.value);
    }
  } finally { await reader.cancel(); }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
}
export class ScannerCatalog {
  private readonly cache = new Map<ScannerName, { release: ScannerRelease; at: number }>();
  constructor(private readonly transport: typeof fetch = fetch, private readonly now = Date.now) {}
  private async download(url: string): Promise<string> {
    let target = new URL(url);
    for (let redirects = 0; redirects < 4; redirects++) {
      if (target.protocol !== "https:" || target.username || target.password || target.port
        || !["api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "pypi.org"].includes(target.hostname)) {
        throw new AdministrationUnavailableError("Scanner-Katalog lieferte eine nicht erlaubte Downloadadresse.");
      }
      const response = await this.transport(target, {
        headers: { Accept: "application/json, text/plain", "User-Agent": "automated-codesigning-scanner-updates" },
        signal: AbortSignal.timeout(15000), redirect: "manual",
      });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        await response.body?.cancel();
        if (!location) break;
        target = new URL(location, target); continue;
      }
      if (!response.ok || !response.body) {
        await response.body?.cancel();
        throw new AdministrationUnavailableError(`Scanner-Katalog nicht erreichbar (HTTP ${response.status}). Spaeter erneut pruefen.`);
      }
      return scannerResponseText(response, target.hostname === "pypi.org" ? 16_000_000 : 1_000_000);
    }
    throw new AdministrationUnavailableError("Scanner-Katalog: zu viele oder ungueltige Weiterleitungen.");
  }
  async latest(scanner: ScannerName, fresh = false): Promise<ScannerRelease> {
    try { return await this.readLatest(scanner, fresh); }
    catch (error) {
      if (error instanceof AdministrationUnavailableError) throw error;
      throw new AdministrationUnavailableError("Scanner-Katalogantwort ungueltig oder Verbindung fehlgeschlagen. Spaeter erneut pruefen.");
    }
  }
  private async readLatest(scanner: ScannerName, fresh: boolean): Promise<ScannerRelease> {
    const cached = this.cache.get(scanner);
    if (!fresh && cached && this.now() - cached.at < 300000) return { ...cached.release };
    let version: string;
    let sha256: string | undefined;
    if (scanner === "Semgrep") {
      const metadata = z.object({ info: z.object({ version: scannerVersionSchema }) }).parse(
        JSON.parse(await this.download("https://pypi.org/pypi/semgrep/json")));
      version = metadata.info.version;
    } else {
      const repository = scanner === "PSScriptAnalyzer" ? "PowerShell/PSScriptAnalyzer" : "gitleaks/gitleaks";
      const metadata = githubRelease.parse(JSON.parse(await this.download(`https://api.github.com/repos/${repository}/releases/latest`)));
      version = scannerVersionSchema.parse(metadata.tag_name.replace(/^v/, ""));
      if (scanner === "Gitleaks") {
        const content = await this.download(`https://github.com/gitleaks/gitleaks/releases/download/v${version}/gitleaks_${version}_checksums.txt`);
        const filename = `gitleaks_${version}_linux_x64.tar.gz`;
        const matches = content.split(/\r?\n/).flatMap(line => {
          const match = /^([a-f0-9]{64})\s+\*?(\S+)$/.exec(line);
          return match?.[2] === filename ? [match[1]!] : [];
        });
        if (matches.length !== 1) throw new AdministrationUnavailableError("Gitleaks-Pruefsumme konnte nicht eindeutig bestaetigt werden.");
        sha256 = matches[0]!;
      }
    }
    const release: ScannerRelease = { scanner, version, checkedAt: new Date(this.now()).toISOString(), ...(sha256 ? { sha256 } : {}) };
    this.cache.set(scanner, { release, at: this.now() });
    return { ...release };
  }
}
