import { z } from "zod";
import { baselineScannerVersions, scannerVersionSchema } from "../scanner-models.js";

export const GITLEAKS_VERSION = baselineScannerVersions.Gitleaks;
export const secretScanEngine = "Gitleaks";
export const secretReportPath = (id: string) => `${id}/gitleaks.json`;
export const secretFindingSchema = z.object({
  ruleId: z.string().regex(/^[a-zA-Z0-9_-]{1,256}$/),
  startLine: z.number().int().min(1), endLine: z.number().int().min(1),
  startColumn: z.number().int().min(0), endColumn: z.number().int().min(0),
}).strict();
export const secretResultSchema = z.object({
  engineVersion: scannerVersionSchema,
  findings: z.array(secretFindingSchema).max(1000),
}).strict();
export type SecretScanResult = z.infer<typeof secretResultSchema>;
export const secretReportSchema = z.object({
  submissionId: z.uuid(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  engine: z.literal(secretScanEngine), engineVersion: scannerVersionSchema,
  startedAt: z.iso.datetime(), finishedAt: z.iso.datetime(), workerPrincipalId: z.uuid(),
  status: z.enum(["COMPLETED", "FAILED"]),
  result: secretResultSchema.optional(), error: z.string().min(1).max(2000).optional(),
  signingAllowed: z.literal(false),
}).strict().superRefine((value, context) => {
  if ((value.status === "COMPLETED" && (!value.result || value.error))
    || (value.status === "FAILED" && (!value.error || value.result))
    || (value.result && value.result.engineVersion !== value.engineVersion)) {
    context.addIssue({ code: "custom", message: "Unvollstaendiger Secret-Scan-Bericht." });
  }
});
export const secretAuditSchema = z.object({
  engine: z.literal(secretScanEngine), engineVersion: scannerVersionSchema,
  workerPrincipalId: z.uuid().optional(),
  reportBlobName: z.string().optional(), reportSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  findingCount: z.number().int().min(0).max(1000).optional(),
  error: z.string().min(1).max(2000).optional(),
}).strict();
