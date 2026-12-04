import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, extname, join, resolve } from "node:path";
import { z } from "zod";
import { SEMGREP_VERSION, analyzerResultSchema, type AnalyzerResult } from "../cloud/static-analysis.js";
import { scannerEnvironment } from "./process.js";
import { MAX_FILE_BYTES } from "../models.js";
import { scannerVersionSchema } from "../scanner-models.js";

const outputSchema = z.object({
  version: scannerVersionSchema,
  errors: z.array(z.unknown()).max(1000),
  skipped_rules: z.array(z.unknown()).max(1000).optional(),
  paths: z.object({ scanned: z.array(z.string()), skipped: z.array(z.unknown()).optional() }),
  results: z.array(z.object({
    check_id: z.string().min(1).max(256), path: z.string(),
    start: z.object({ line: z.number().int().min(1), col: z.number().int().min(1) }),
    extra: z.object({ message: z.string().max(16000), severity: z.enum(["ERROR", "WARNING", "INFO"]) }),
  })).max(1000),
});

export function parseSemgrepReport(raw: unknown, input: string, version: string = SEMGREP_VERSION): AnalyzerResult {
  const report = outputSchema.parse(raw);
  if (report.version !== version || report.errors.length || report.skipped_rules?.length || report.paths.scanned.length !== 1 || resolve(report.paths.scanned[0]!) !== resolve(input)
    || report.paths.skipped?.length || report.results.some(finding => resolve(finding.path) !== resolve(input))) {
    throw new Error("Semgrep hat die Originaldatei nicht vollstaendig analysiert.");
  }
  return analyzerResultSchema.parse({
    engineVersion: version,
    findings: report.results.map(finding => ({
      ruleName: finding.check_id, severity: { ERROR: "Error", WARNING: "Warning", INFO: "Information" }[finding.extra.severity],
      message: finding.extra.message, line: finding.start.line, column: finding.start.col, suppressed: false,
    })),
  });
}

export class SemgrepAnalyzer {
  async analyze(bytes: Buffer, signal: AbortSignal, filename: string, version: string = SEMGREP_VERSION): Promise<AnalyzerResult> {
    scannerVersionSchema.parse(version);
    const extension = extname(filename).toLowerCase();
    if (![".py", ".java", ".js"].includes(extension)) throw new Error("Semgrep: nicht unterstuetzte Sprache.");
    const directory = await mkdtemp(join(tmpdir(), "codesigning-semgrep-"));
    try {
      const input = join(directory, `source${extension}`);
      await writeFile(input, bytes, { flag: "wx", mode: 0o600 });
      const versioned = join("/opt/scanners/semgrep", version, "bin", "python");
      const executable = version !== SEMGREP_VERSION || existsSync(versioned) ? versioned : "semgrep";
      const env: NodeJS.ProcessEnv = { ...scannerEnvironment(), SEMGREP_SEND_METRICS: "off" };
      // Semgrep delegates to pysemgrep through PATH; bind that process to the same version.
      if (executable !== "semgrep") env.PATH = `${dirname(executable)}${delimiter}${env.PATH ?? ""}`;
      const result = await promisify(execFile)(executable, [
        ...(executable === "semgrep" ? [] : [join("/opt/scanners/semgrep", version, "bin", "semgrep")]),
        "scan", "--config", resolve("worker", "semgrep", "rules.yaml"), "--json", "--strict", "--oss-only",
        "--metrics=off", "--disable-version-check", "--no-git-ignore", "--no-rewrite-rule-ids", "--disable-nosem",
        "--max-target-bytes", String(MAX_FILE_BYTES), "--jobs", "1", "--timeout", "30", input,
      ], { cwd: directory, env,
        signal, timeout: 60000, maxBuffer: 2_000_000, windowsHide: true });
      return parseSemgrepReport(JSON.parse(result.stdout), input, version);
    } catch (error) {
      signal.throwIfAborted();
      // CLI output can contain source code. Do not copy it into reports or logs.
      throw new Error("Semgrep-Analyse fehlgeschlagen: Installation, Regeln, Parser oder Zeitlimit pruefen.", { cause: error instanceof SyntaxError ? error.name : undefined });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}
