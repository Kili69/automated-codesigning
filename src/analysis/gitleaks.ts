import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { promisify } from "node:util";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { z } from "zod";
import { GITLEAKS_VERSION, secretResultSchema, type SecretScanResult } from "../cloud/secret-scan.js";
import { scannerEnvironment } from "./process.js";
import { isAllowedFileName } from "../models.js";
import { scannerVersionSchema } from "../scanner-models.js";

export interface SecretScanner {
  analyze(bytes: Buffer, signal: AbortSignal, filename?: string, version?: string): Promise<SecretScanResult>;
}
const rawFindings = z.array(z.object({
  RuleID: z.string(), Secret: z.literal("REDACTED"),
  StartLine: z.number(), EndLine: z.number(), StartColumn: z.number(), EndColumn: z.number(),
})).max(1000);

export function parseGitleaksReport(content: Buffer, detected: boolean, version: string = GITLEAKS_VERSION): SecretScanResult {
  scannerVersionSchema.parse(version);
  let result: SecretScanResult;
  try {
    if (content.length > 2_000_000) throw new Error("Report limit");
    const findings = rawFindings.parse(JSON.parse(content.toString("utf8")));
    result = secretResultSchema.parse({
      engineVersion: version,
      findings: findings.map(item => ({ ruleId: item.RuleID, startLine: item.StartLine,
        endLine: item.EndLine, startColumn: item.StartColumn, endColumn: item.EndColumn })),
    });
  } catch {
    throw new Error("Gitleaks-Bericht ist ungueltig, nicht redigiert oder ueberschreitet das Befundlimit.");
  }
  if (detected !== (result.findings.length > 0)) throw new Error("Gitleaks-Exitcode und Befundanzahl widersprechen sich.");
  return result;
}

export class GitleaksScanner implements SecretScanner {
  async analyze(bytes: Buffer, signal: AbortSignal, filename = "source.ps1", version: string = GITLEAKS_VERSION): Promise<SecretScanResult> {
    scannerVersionSchema.parse(version);
    const versioned = join("/opt/scanners/gitleaks", version, "gitleaks");
    const executable = version !== GITLEAKS_VERSION || existsSync(versioned) ? versioned : "gitleaks";
    if (!isAllowedFileName(filename)) throw new Error("Gitleaks: ungueltiger Quelldateiname.");
    const directory = await mkdtemp(join(tmpdir(), "codesigning-gitleaks-"));
    try {
      const options = { cwd: directory, env: scannerEnvironment(), signal, timeout: 45000,
        maxBuffer: 2_000_000, windowsHide: true };
      const execute = promisify(execFile);
      try {
        const actual = await execute(executable, ["version"], options);
        if (actual.stdout.trim() !== version) throw new Error("Unexpected version");
      } catch {
        throw new Error(`Gitleaks ${version} nicht verfuegbar oder Startpruefung fehlgeschlagen.`);
      }
      const input = join(directory, filename);
      const report = join(directory, "report.json");
      const ignore = join(directory, "empty.ignore");
      await writeFile(input, bytes, { flag: "wx" });
      await writeFile(ignore, "", { flag: "wx" });
      let detected = false;
      try {
        await execute(executable, ["dir", input, "--config", resolve("worker", "gitleaks", "config.toml"),
          "--gitleaks-ignore-path", ignore, "--ignore-gitleaks-allow", "--redact=100",
          "--exit-code", "10", "--report-format", "json", "--report-path", report,
          "--log-level", "error", "--no-banner"], options);
      } catch (error) {
        if (error instanceof Error && "code" in error && error.code === 10) detected = true;
        else throw new Error("Gitleaks-Ausfuehrung fehlgeschlagen, abgebrochen oder Zeit-/Ausgabelimit erreicht.");
      }
      // Never propagate source snippets, Secret, Match or raw scanner output.
      let content: Buffer;
      try {
        content = await readFile(report);
      } catch {
        throw new Error("Gitleaks-Bericht konnte nicht gelesen werden.");
      }
      return parseGitleaksReport(content, detected, version);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}
