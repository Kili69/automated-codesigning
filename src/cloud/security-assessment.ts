import { z } from "zod";
import { securityRiskLevels, securityRiskSchema } from "../risk-levels.js";

export const assessmentEngine = "AzureAIFoundry";
export const ASSESSMENT_PROMPT_VERSION = "scanner-review-v8";
export const assessmentDisclaimer = "Static AI assessment, not an execution or penetration test and not a security guarantee.";
const promptVersionSchema = z.enum(["scanner-review-v1", "scanner-review-v2", "scanner-review-v3", "scanner-review-v4", "scanner-review-v5", "scanner-review-v6", "scanner-review-v7", ASSESSMENT_PROMPT_VERSION]);
export const MAX_ASSESSMENT_CHUNKS = 64;
export const assessmentValidationFailures = [
  "invalid_json", "invalid_schema", "incomplete_scanners", "risk_inconsistent",
  "invalid_line", "redacted_line", "excerpt_mismatch", "insufficient_evidence",
] as const;
export type AssessmentValidationFailure = typeof assessmentValidationFailures[number];
export const assessmentReportPath = (id: string) => `${id}/security-assessment.json`;
export const scannerNames = ["PSScriptAnalyzer", "Semgrep", "Gitleaks"] as const;
const consideration = z.string().trim().min(1).max(2000);
export const securityAssessmentSchema = z.object({
  risk: securityRiskSchema,
  codeDescription: z.string().trim().min(1).max(1200),
  reasoning: z.string().trim().min(1).max(3000),
  findings: z.array(z.object({
    risk: securityRiskSchema.refine(value => value !== securityRiskLevels[0]),
    line: z.number().int().min(1),
    codeExcerpt: z.string().min(1).max(500).refine(value => value.trim().length > 0),
    explanation: z.string().trim().min(1).max(2000),
    recommendation: z.string().trim().min(1).max(2000),
  }).strict()).max(50),
  scannerConsiderations: z.union([
    z.object({ PSScriptAnalyzer: consideration, Gitleaks: consideration }).strict(),
    z.object({ Semgrep: consideration, Gitleaks: consideration }).strict(),
  ]),
}).strict();
export type SecurityAssessment = z.infer<typeof securityAssessmentSchema>;
const combinedConsideration = z.string().trim().min(1).max(2200 * MAX_ASSESSMENT_CHUNKS);
export const fileSecurityAssessmentSchema = securityAssessmentSchema.extend({
  codeDescription: z.string().trim().min(1).max(1400 * MAX_ASSESSMENT_CHUNKS),
  reasoning: z.string().trim().min(1).max(3200 * MAX_ASSESSMENT_CHUNKS),
  findings: z.array(securityAssessmentSchema.shape.findings.element).max(50 * MAX_ASSESSMENT_CHUNKS),
  scannerConsiderations: z.union([
    z.object({ PSScriptAnalyzer: combinedConsideration, Gitleaks: combinedConsideration }).strict(),
    z.object({ Semgrep: combinedConsideration, Gitleaks: combinedConsideration }).strict(),
  ]),
});
export const assessmentCoverageSchema = z.object({
  sourceCharacters: z.number().int().min(1),
  chunks: z.array(z.object({
    startCharacter: z.number().int().min(0), endCharacter: z.number().int().min(1),
    startLine: z.number().int().min(1), endLine: z.number().int().min(1),
    modelAttempts: z.number().int().min(1).max(2),
    correctedValidationFailure: z.enum(assessmentValidationFailures).optional(),
  }).strict()).min(1).max(MAX_ASSESSMENT_CHUNKS),
}).strict().superRefine((value, context) => {
  let covered = 0;
  for (const [index, chunk] of value.chunks.entries()) {
    if (chunk.startCharacter > covered || chunk.endCharacter <= covered || chunk.endCharacter > value.sourceCharacters
      || chunk.endLine < chunk.startLine || (index === 0 && (chunk.startCharacter !== 0 || chunk.startLine !== 1))
      || (chunk.modelAttempts === 2) !== Boolean(chunk.correctedValidationFailure)) {
      context.addIssue({ code: "custom", message: "Unvollstaendige KI-Abschnittsabdeckung." });
    }
    covered = chunk.endCharacter;
  }
  if (covered !== value.sourceCharacters) context.addIssue({ code: "custom", message: "KI-Abdeckung endet vor dem Dateiende." });
});
export type AssessmentCoverage = z.infer<typeof assessmentCoverageSchema>;
const evidenceReference = z.object({
  reportBlobName: z.string().min(1), reportSha256: z.string().regex(/^[a-f0-9]{64}$/),
}).strict();
export const assessmentInputsSchema = z.union([
  z.object({ PSScriptAnalyzer: evidenceReference, Gitleaks: evidenceReference }).strict(),
  z.object({ Semgrep: evidenceReference, Gitleaks: evidenceReference }).strict(),
]);
export const assessmentReportSchema = z.object({
  submissionId: z.uuid(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  engine: z.literal(assessmentEngine), engineVersion: promptVersionSchema,
  startedAt: z.iso.datetime(), finishedAt: z.iso.datetime(), workerPrincipalId: z.uuid(),
  status: z.enum(["COMPLETED", "FAILED"]),
  deployment: z.string().min(1).max(64), model: z.string().min(1).max(256).optional(),
  modelAttempts: z.number().int().min(1).max(2).optional(),
  correctedValidationFailure: z.enum(assessmentValidationFailures).optional(),
  coverage: assessmentCoverageSchema.optional(),
  inputs: assessmentInputsSchema.optional(),
  missingScanners: z.array(z.enum(scannerNames)).max(2),
  assessment: fileSecurityAssessmentSchema.optional(), error: z.string().min(1).max(2000).optional(),
  signingAllowed: z.literal(false),
  disclaimer: z.enum(["Statische KI-Bewertung, kein Ausfuehrungs- oder Penetrationstest und keine Sicherheitsgarantie.", assessmentDisclaimer]),
}).strict().superRefine((value, context) => {
  if ((value.status === "COMPLETED" && (!value.assessment || !value.model || !value.inputs || value.error))
    || (value.status === "FAILED" && (!value.error || value.assessment))
    || (value.missingScanners.length > 0 && value.assessment?.risk === securityRiskLevels[0])
    || (value.correctedValidationFailure && (value.status !== "COMPLETED" || value.modelAttempts !== 2))
    || (value.status === "COMPLETED" && value.modelAttempts === 2 && !value.correctedValidationFailure)
    || (value.coverage && (value.status !== "COMPLETED"
      || (value.coverage.chunks.length > 1 && value.assessment?.risk === securityRiskLevels[0])
      || value.modelAttempts !== Math.max(...value.coverage.chunks.map(chunk => chunk.modelAttempts))))
    || (value.inputs && value.assessment
      && ("Semgrep" in value.inputs) !== ("Semgrep" in value.assessment.scannerConsiderations))) {
    context.addIssue({ code: "custom", message: "Unvollstaendige oder widerspruechliche KI-Bewertung." });
  }
});
export const assessmentAuditSchema = z.object({
  engine: z.literal(assessmentEngine), engineVersion: promptVersionSchema,
  workerPrincipalId: z.uuid(), reportBlobName: z.string().optional(),
  reportSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  findingCount: z.number().int().min(0).max(50 * MAX_ASSESSMENT_CHUNKS).optional(),
  error: z.string().min(1).max(2000).optional(),
  risk: securityRiskSchema.optional(),
}).strict();
