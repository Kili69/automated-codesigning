import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";
import { analyzerResultSchema, type AnalyzerResult } from "../cloud/static-analysis.js";
import { scannerEnvironment } from "./process.js";
import { baselineScannerVersions, scannerVersionSchema } from "../scanner-models.js";
import { isPowerShellFileName } from "../models.js";

export interface StaticAnalyzer {
  analyze(bytes: Buffer, signal: AbortSignal, version?: string, filename?: string): Promise<AnalyzerResult>;
}
export class PowerShellAnalyzer implements StaticAnalyzer {
  async analyze(bytes: Buffer, signal: AbortSignal, version: string = baselineScannerVersions.PSScriptAnalyzer,
    filename = "source.ps1"): Promise<AnalyzerResult> {
    scannerVersionSchema.parse(version);
    if (!isPowerShellFileName(filename)) throw new Error("PSScriptAnalyzer: nicht unterstuetztes Dateiformat.");
    const directory = await mkdtemp(join(tmpdir(), "codesigning-pssa-"));
    try {
      const input = join(directory, `source${extname(filename).toLowerCase()}`);
      await writeFile(input, bytes, { flag: "wx" });
      const result = await promisify(execFile)("pwsh", [
        "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
        resolve("worker", "powershell", "Invoke-StaticAnalysis.ps1"), "-InputPath", input, "-AnalyzerVersion", version,
      ], { cwd: directory, env: scannerEnvironment(), signal, timeout: 45000, maxBuffer: 2_000_000, windowsHide: true });
      const report = analyzerResultSchema.parse(JSON.parse(result.stdout));
      if (report.engineVersion !== version) throw new Error("PSScriptAnalyzer-Version stimmt nicht mit dem Auftrag ueberein.");
      return report;
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}
