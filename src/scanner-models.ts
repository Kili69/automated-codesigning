import { z } from "zod";

export const scannerNames = ["PSScriptAnalyzer", "Semgrep", "Gitleaks"] as const;
export const scannerNameSchema = z.enum(scannerNames);
export const scannerVersionSchema = z.string().max(40).regex(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?$/);
export const scannerVersionsSchema = z.object({
  PSScriptAnalyzer: scannerVersionSchema, Semgrep: scannerVersionSchema, Gitleaks: scannerVersionSchema,
}).strict();
export const baselineScannerVersions = { PSScriptAnalyzer: "1.25.0", Semgrep: "1.184.0", Gitleaks: "8.30.1" } as const;
export type ScannerName = z.infer<typeof scannerNameSchema>;
export type ScannerVersions = z.infer<typeof scannerVersionsSchema>;
export function newerScannerVersion(candidate: string, current: string): boolean {
  const left = scannerVersionSchema.parse(candidate).split(".").map(BigInt);
  const right = scannerVersionSchema.parse(current).split(".").map(BigInt);
  for (let i = 0; i < 4; i++) {
    const difference = (left[i] ?? 0n) - (right[i] ?? 0n);
    if (difference) return difference > 0n;
  }
  return false;
}
export const scannerUpdatePhaseSchema = z.enum([
  "queued", "starting", "building", "activating", "rollingBack", "completed", "failed", "unconfirmed",
]);
export const scannerOperationViewSchema = z.object({
  id: z.uuid(), scanner: scannerNameSchema, from: scannerVersionSchema, to: scannerVersionSchema,
  phase: scannerUpdatePhaseSchema, createdAt: z.iso.datetime(), updatedAt: z.iso.datetime(),
  message: z.string().max(1000).nullable(),
}).strict();
export const scannerStatusSchema = z.object({
  current: scannerVersionsSchema.nullable(), image: z.string().max(512).nullable(),
  canUpdate: z.boolean(), reason: z.string().max(1000).nullable(),
  operation: scannerOperationViewSchema.nullable(),
}).strict();
export const scannerLatestSchema = z.object({
  scanner: scannerNameSchema, version: scannerVersionSchema, checkedAt: z.iso.datetime(),
}).strict();
export const scannerUpdateRequestSchema = z.object({
  scanner: scannerNameSchema, version: scannerVersionSchema, currentVersion: scannerVersionSchema,
  expectedImage: z.string().min(1).max(512), confirmed: z.literal(true),
}).strict();
export type ScannerStatus = z.infer<typeof scannerStatusSchema>;
export type ScannerOperationView = z.infer<typeof scannerOperationViewSchema>;
export type ScannerLatest = z.infer<typeof scannerLatestSchema>;
export type ScannerUpdateRequest = z.infer<typeof scannerUpdateRequestSchema>;
export const scannerUpdatePending = (phase: ScannerOperationView["phase"]) =>
  !["completed", "failed"].includes(phase);
