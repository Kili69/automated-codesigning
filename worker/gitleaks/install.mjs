import { readFile, writeFile, mkdtemp, mkdir, copyFile, chmod, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

if (process.platform !== "linux" || process.arch !== "x64") throw new Error("Gitleaks image build requires Linux x64.");
const requirements = JSON.parse(await readFile(new URL("./requirements.json", import.meta.url), "utf8"));
if (!/^\d+\.\d+\.\d+$/.test(requirements.version) || !/^[a-f0-9]{64}$/.test(requirements.linuxX64Sha256)) {
  throw new Error("Invalid Gitleaks version or archive hash.");
}
const destination = process.argv[2] ?? "/usr/local/bin/gitleaks";
if (destination !== "/usr/local/bin/gitleaks"
  && destination !== `/opt/scanners/gitleaks/${requirements.version}/gitleaks`) throw new Error("Invalid Gitleaks installation path.");
const directory = await mkdtemp(join(tmpdir(), "gitleaks-install-"));
try {
  const archiveName = `gitleaks_${requirements.version}_linux_x64.tar.gz`;
  const response = await fetch(`https://github.com/gitleaks/gitleaks/releases/download/v${requirements.version}/${archiveName}`,
    { signal: AbortSignal.timeout(60000) });
  if (!response.ok) throw new Error(`Gitleaks download failed: HTTP ${response.status}`);
  const archive = Buffer.from(await response.arrayBuffer());
  if (createHash("sha256").update(archive).digest("hex") !== requirements.linuxX64Sha256) throw new Error("Gitleaks archive hash mismatch.");
  const path = join(directory, archiveName);
  await writeFile(path, archive, { flag: "wx" });
  execFileSync("tar", ["-xzf", path, "-C", directory, "gitleaks", "LICENSE"], { timeout: 30000 });
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(directory, "gitleaks"), destination);
  await chmod(destination, 0o755);
  const licenseDirectory = destination === "/usr/local/bin/gitleaks" ? "/usr/local/share/licenses/gitleaks" : dirname(destination);
  await mkdir(licenseDirectory, { recursive: true });
  await copyFile(join(directory, "LICENSE"), join(licenseDirectory, "LICENSE"));
  if (execFileSync(destination, ["version"], { encoding: "utf8", timeout: 10000 }).trim() !== requirements.version) {
    throw new Error("Installed Gitleaks version mismatch.");
  }
} finally {
  await rm(directory, { recursive: true, force: true });
}
