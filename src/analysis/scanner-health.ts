import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { scannerVersionsSchema, type ScannerVersions } from "../scanner-models.js";
import { PowerShellAnalyzer } from "./powershell.js";
import { GitleaksScanner } from "./gitleaks.js";
import { SemgrepAnalyzer } from "./semgrep.js";

export async function installedScannerVersions(): Promise<ScannerVersions> {
  return scannerVersionsSchema.parse(JSON.parse(await readFile(resolve("worker", "scanners", "versions.json"), "utf8")));
}
export async function verifyScannerVersions(versions: ScannerVersions): Promise<void> {
  const signal = AbortSignal.timeout(240000);
  const analyzer = new PowerShellAnalyzer();
  const secretScanner = new GitleaksScanner();
  const sourceAnalyzer = new SemgrepAnalyzer();
  const powerShell = Buffer.from("param()\n");
  if ((await analyzer.analyze(powerShell, signal, versions.PSScriptAnalyzer)).findings.length) {
    throw new Error("PSScriptAnalyzer-Startpruefung lieferte unerwartete Diagnosen.");
  }
  if ((await secretScanner.analyze(powerShell, signal, "startup.ps1", versions.Gitleaks)).findings.length) {
    throw new Error("Gitleaks-Startpruefung lieferte unerwartete Befunde.");
  }
  for (const [filename, source] of [["startup.py", "pass\n"], ["Startup.java", "class Startup {}\n"], ["startup.js", "const value = 1;\n"]] as const) {
    if ((await sourceAnalyzer.analyze(Buffer.from(source), signal, filename, versions.Semgrep)).findings.length) {
      throw new Error("Semgrep-Startpruefung lieferte unerwartete Diagnosen.");
    }
  }
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const versions = await installedScannerVersions();
  await verifyScannerVersions(versions);
  console.log(JSON.stringify({ scannerProtocol: 1, versions, verified: true }));
}
