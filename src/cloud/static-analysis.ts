import { z } from "zod";
import { actorSchema } from "./auth.js";
import { isPowerShellFileName } from "../models.js";
import { baselineScannerVersions, scannerVersionSchema, type ScannerVersions } from "../scanner-models.js";

export const PSSA_VERSION = baselineScannerVersions.PSScriptAnalyzer;
export const analysisEngine = "PSScriptAnalyzer";
export const SEMGREP_VERSION = baselineScannerVersions.Semgrep;
export const sourceAnalysisEngine = "Semgrep";
export const staticEngineSchema = z.enum([analysisEngine, sourceAnalysisEngine]);
export function staticAnalysisFor(filename: string, versions: ScannerVersions = baselineScannerVersions) {
  return isPowerShellFileName(filename)
    ? { engine: analysisEngine, engineVersion: versions.PSScriptAnalyzer }
    : { engine: sourceAnalysisEngine, engineVersion: versions.Semgrep };
}
export const pendingAnalysisPrefix = "analysis-pending/";
export const pendingAnalysisPath = (id: string) => `${pendingAnalysisPrefix}${id}.json`;
export const staticReportPath = (id: string, engine: string = analysisEngine) =>
  `${id}/${engine === sourceAnalysisEngine ? "semgrep" : "psscriptanalyzer"}.json`;
const versionSchema = scannerVersionSchema;
export const analysisRequestSchema = z.object({
  submissionId: z.uuid(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  requestedAt: z.iso.datetime(), actor: actorSchema,
  engine: staticEngineSchema, engineVersion: versionSchema,
  secretScan: z.literal("Gitleaks").optional(),
  secretScanVersion: scannerVersionSchema.optional(),
  securityAssessment: z.literal("AzureAIFoundry").optional(),
}).strict();
export const findingSchema = z.object({
  ruleName: z.string().min(1).max(256), severity: z.enum(["Error", "Warning", "Information", "ParseError"]),
  message: z.string().max(16000), suppressed: z.boolean(),
  line: z.number().int().min(0), column: z.number().int().min(0),
}).strict();
export const analyzerResultSchema = z.object({
  engineVersion: versionSchema, powerShellVersion: z.string().min(1).max(100).optional(),
  findings: z.array(findingSchema).max(1000),
}).strict();
export type AnalyzerResult = z.infer<typeof analyzerResultSchema>;
export const staticReportSchema = z.object({
  submissionId: z.uuid(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  engine: staticEngineSchema, engineVersion: versionSchema,
  startedAt: z.iso.datetime(), finishedAt: z.iso.datetime(),
  workerPrincipalId: z.uuid(), status: z.enum(["COMPLETED", "FAILED"]),
  result: analyzerResultSchema.optional(),
  error: z.string().min(1).max(2000).optional(),
  signingAllowed: z.literal(false),
}).strict().superRefine((value, context) => {
  if ((value.status === "COMPLETED" && (!value.result || value.error))
    || (value.status === "FAILED" && (!value.error || value.result))
    || (value.result && (value.result.engineVersion !== value.engineVersion
      || (value.engine === analysisEngine ? !value.result.powerShellVersion : value.result.powerShellVersion !== undefined)))) {
    context.addIssue({ code: "custom", message: "Unvollstaendiger Analysebericht." });
  }
});
export const analysisAuditSchema = z.object({
  engine: staticEngineSchema, engineVersion: versionSchema,
  workerPrincipalId: z.uuid().optional(),
  reportBlobName: z.string().optional(), reportSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  findingCount: z.number().int().min(0).max(1000).optional(),
  error: z.string().min(1).max(2000).optional(),
}).strict();
export type StaticAnalysisState = "PENDING" | "RUNNING" | "COMPLETED" | "FAILED" | "UNCERTAIN";
