import { z } from "zod";
import { automaticSigningModeSchema, securityRiskLevels } from "./risk-levels.js";
import { timestampUrlSchema } from "./admin-models.js";
import { createTranslator, type Language } from "./i18n.js";

/** Outcome stored with a signature; a failed time stamp never blocks the signed file. */
export const timestampOutcomeSchema = z.object({
  status: z.enum(["GRANTED", "FAILED"]),
  authority: timestampUrlSchema,
  time: z.iso.datetime().optional(),
  error: z.string().min(1).max(500).optional(),
}).strict();
export type TimestampOutcome = z.infer<typeof timestampOutcomeSchema>;
/** User-facing sentence for a time-stamp outcome; failures are phrased as warnings. */
export function timestampSummary(timestamp: TimestampOutcome | undefined, language: Language = "de"): string | undefined {
  if (!timestamp) return undefined;
  const t = createTranslator(language);
  if (timestamp.status === "GRANTED") {
    const time = timestamp.time ? new Date(timestamp.time).toLocaleString(language === "en" ? "en-GB" : "de-DE", { dateStyle: "medium", timeStyle: "medium" }) : undefined;
    return t(`Mit Zeitstempel${time ? ` vom ${time}` : ""} (${timestamp.authority}).`,
      `Timestamped${time ? ` at ${time}` : ""} (${timestamp.authority}).`);
  }
  return t(`Warnung: Zeitstempel fehlgeschlagen${timestamp.error ? ` (${timestamp.error})` : ""}. Die Datei ist signiert, aber ohne Zeitstempel; die Signatur gilt nur bis zum Ablauf des Zertifikats.`,
    `Warning: timestamp failed${timestamp.error ? ` (${timestamp.error})` : ""}. The file is signed without a timestamp; the signature is valid only until the certificate expires.`);
}

export const releaseStates = ["AWAITING_ANALYSIS", "AWAITING_APPROVAL", "QUEUED", "SIGNING", "SIGNED", "DENIED", "FAILED", "UNCERTAIN"] as const;
export const releaseViewSchema = z.object({
  state: z.enum(releaseStates),
  sourceSha256: z.string().regex(/^[a-f0-9]{64}$/),
  evidenceSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  risk: z.enum(securityRiskLevels).optional(),
  decision: z.enum(["APPROVE", "DENY"]).optional(),
  mode: z.enum(["AUTOMATIC", "MANUAL"]).optional(),
  automaticSigningMode: automaticSigningModeSchema.optional(),
  comment: z.string().optional(),
  incompleteAnalysis: z.array(z.enum(["staticAnalysis", "secretScan", "securityAssessment"])).optional(),
  approverName: z.string().optional(),
  decidedAt: z.string().optional(),
  downloadAvailable: z.boolean(),
  certificateName: z.string().optional(),
  signedSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  signatureFormat: z.enum(["AUTHENTICODE", "DETACHED"]).optional(),
  timestamp: timestampOutcomeSchema.optional(),
  message: z.string().optional(),
});
export type ReleaseView = z.infer<typeof releaseViewSchema>;
export const releaseAuditSchema = z.object({
  decisionId: z.uuid(),
  decisionSha256: z.string().regex(/^[a-f0-9]{64}$/),
  evidenceSha256: z.string().regex(/^[a-f0-9]{64}$/),
  mode: z.enum(["AUTOMATIC", "MANUAL"]),
  automaticSigningMode: automaticSigningModeSchema.optional(),
  decision: z.enum(["APPROVE", "DENY"]),
  comment: z.string().min(1).max(2000),
  workerPrincipalId: z.uuid().optional(),
  artifactSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  resultSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  certificateThumbprint: z.string().optional(),
  timestamp: timestampOutcomeSchema.optional(),
  error: z.string().max(2000).optional(),
}).strict();
