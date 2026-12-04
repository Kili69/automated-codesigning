import { gzipSync } from "node:zlib";
import { scannerVersionsSchema, type ScannerName, type ScannerVersions } from "../scanner-models.js";
import type { ScannerRelease } from "./scanner-catalog.js";

export const scannerImagePattern = /^[a-z0-9]{5,50}\.azurecr\.io\/[a-z0-9][a-z0-9/_.-]*@sha256:[a-f0-9]{64}$/;
function tarEntry(name: string, text: string): Buffer {
  const content = Buffer.from(text, "utf8");
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, "ascii");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(`${content.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(32, 148, 156);
  header.write("0", 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return Buffer.concat([header, content, Buffer.alloc((512 - content.length % 512) % 512)]);
}
export function scannerBuildContext(base: string, scanner: ScannerName, release: ScannerRelease, previous: ScannerVersions): Buffer {
  if (!scannerImagePattern.test(base) || release.scanner !== scanner) throw new Error("Untrusted scanner build input.");
  const versions = scannerVersionsSchema.parse({ ...previous, [scanner]: release.version });
  const version = versions[scanner];
  const files: [string, string][] = [["versions.json", JSON.stringify(versions)]];
  let install: string;
  if (scanner === "PSScriptAnalyzer") {
    install = `RUN HOME=/root pwsh -NoLogo -NoProfile -NonInteractive -Command '$ErrorActionPreference="Stop"; Save-Module -Name PSScriptAnalyzer -RequiredVersion "${version}" -Repository PSGallery -Path /usr/local/share/powershell/Modules -Force; Import-Module PSScriptAnalyzer -RequiredVersion "${version}"'`;
  } else if (scanner === "Semgrep") {
    const directory = `/opt/scanners/semgrep/${version}`;
    install = `RUN python3 -m venv ${directory} && ${directory}/bin/pip install --no-cache-dir 'semgrep==${version}'`;
  } else {
    if (!release.sha256 || !/^[a-f0-9]{64}$/.test(release.sha256)) throw new Error("Verified Gitleaks checksum required.");
    files.push(["gitleaks.json", JSON.stringify({ version, linuxX64Sha256: release.sha256 })]);
    install = `COPY gitleaks.json /app/worker/gitleaks/requirements.json\nRUN node worker/gitleaks/install.mjs /opt/scanners/gitleaks/${version}/gitleaks`;
  }
  files.unshift(["Dockerfile", `FROM ${base}\nUSER root\n${install}\nCOPY versions.json /app/worker/scanners/versions.json\nUSER 10001:10001\nRUN node dist/src/analysis/scanner-health.js\n`]);
  return gzipSync(Buffer.concat([...files.map(([name, text]) => tarEntry(name, text)), Buffer.alloc(1024)]));
}
