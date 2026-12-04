import { z } from "zod";
import { scannerNameSchema, scannerVersionSchema } from "./scanner-models.js";

export const operationalComponentSchema = z.enum(["web", "analysis", "signer", "scanners"]);
export const operationalSeveritySchema = z.enum(["info", "warning", "error"]);
export const operationalStageSchema = z.enum([
  "staticAnalysis", "secretScan", "securityAssessment", "signing", "email", "email-test",
  "submission", "approval", "certificateSelection", "sourceVerification", "signatureCreation",
  "signatureVerification", "artifactStorage", "signingAudit", "emailPreparation", "emailDispatch", "emailReceipt",
  "queued", "starting", "building", "activating", "rollingBack", "completed", "failed", "unconfirmed", "verified", "resolved",
]);
export const operationalCodeSchema = z.enum([
  "web.started", "web.requestFailed", "web.readinessFailed", "web.submissionFailed", "web.auditFailed", "web.authorizationFailed",
  "web.submissionStarted", "web.submissionStored", "web.analysisQueued", "web.approvalRecorded",
  "analysis.started", "analysis.completed", "analysis.failed", "analysis.retry", "analysis.quarantined",
  "analysis.scanStarted", "analysis.scanCompleted", "analysis.scanFailed", "analysis.scanRetry",
  "signer.started", "signer.completed", "signer.failed", "signer.waiting", "signer.disabled",
  "signer.signStarted", "signer.signCompleted", "signer.signFailed", "signer.mailFailed", "signer.timeBudget",
  "signer.approvalRecorded", "signer.stepStarted", "signer.stepCompleted", "signer.artifactReused",
  "signer.phaseStarted", "signer.phaseCompleted", "signer.mailStarted", "signer.mailAccepted",
  "signer.mailRejected", "signer.mailUnconfirmed", "signer.retry", "signer.quarantined",
  "scanners.transition", "scanners.failed", "scanners.leaseLost", "scanners.reconcileFailed",
]);
type Code = z.infer<typeof operationalCodeSchema>;
type Description = { severity: z.infer<typeof operationalSeveritySchema>; de: string; en: string };
export const operationalDescriptions: Record<Code, Description> = {
  "web.started": { severity: "info", de: "Webdienst gestartet.", en: "Web service started." },
  "web.requestFailed": { severity: "error", de: "Web- oder Administrationsvorgang fehlgeschlagen.", en: "Web or administration operation failed." },
  "web.readinessFailed": { severity: "error", de: "Bereitschaftsprüfung fehlgeschlagen.", en: "Readiness check failed." },
  "web.submissionFailed": { severity: "error", de: "Check-in nicht abgeschlossen.", en: "Check-in did not complete." },
  "web.submissionStarted": { severity: "info", de: "Check-in wird gespeichert.", en: "Check-in is being stored." },
  "web.submissionStored": { severity: "info", de: "Original gespeichert, Integrität geprüft und Audit bestätigt.", en: "Original stored, integrity verified and audit confirmed." },
  "web.analysisQueued": { severity: "info", de: "Analyseauftrag für den Worker bereitgestellt.", en: "Analysis request made available to the worker." },
  "web.approvalRecorded": { severity: "info", de: "Manuelle Entscheidung und Audit bestätigt.", en: "Manual decision and audit confirmed." },
  "web.auditFailed": { severity: "error", de: "Audit konnte nicht vollständig gespeichert werden.", en: "Audit could not be fully saved." },
  "web.authorizationFailed": { severity: "error", de: "Berechtigungen nicht bestätigt; Zugriff bleibt gesperrt.", en: "Authorization unconfirmed; access remains blocked." },
  "analysis.started": { severity: "info", de: "Analysedienst gestartet.", en: "Analysis service started." },
  "analysis.completed": { severity: "info", de: "Analyselauf abgeschlossen.", en: "Analysis run completed." },
  "analysis.failed": { severity: "error", de: "Analyselauf nicht abgeschlossen.", en: "Analysis run did not complete." },
  "analysis.retry": { severity: "warning", de: "Analyseauftrag wird erneut versucht.", en: "Analysis request will be retried." },
  "analysis.quarantined": { severity: "error", de: "Analyseauftrag in die Poison-Queue verschoben.", en: "Analysis request moved to the poison queue." },
  "analysis.scanStarted": { severity: "info", de: "Analyseprüfung gestartet.", en: "Analysis check started." },
  "analysis.scanCompleted": { severity: "info", de: "Analyseprüfung und Audit bestätigt.", en: "Analysis check and audit confirmed." },
  "analysis.scanFailed": { severity: "error", de: "Analyseprüfung fehlgeschlagen.", en: "Analysis check failed." },
  "analysis.scanRetry": { severity: "warning", de: "KI-Ergebnis technisch verworfen; einmaliger Korrekturversuch.", en: "AI result rejected by technical validation; one corrective attempt." },
  "signer.started": { severity: "info", de: "Signaturdienst gestartet.", en: "Signing service started." },
  "signer.completed": { severity: "info", de: "Signaturlauf abgeschlossen.", en: "Signing run completed." },
  "signer.failed": { severity: "error", de: "Signaturlauf nicht abgeschlossen.", en: "Signing run did not complete." },
  "signer.waiting": { severity: "info", de: "Signaturdienst wartet auf ein geprüftes Zertifikat.", en: "Signing service is waiting for a verified certificate." },
  "signer.disabled": { severity: "info", de: "Signaturdienst ist deaktiviert.", en: "Signing service is disabled." },
  "signer.signStarted": { severity: "info", de: "Signierung gestartet.", en: "Signing started." },
  "signer.signCompleted": { severity: "info", de: "Signierung und Audit bestätigt.", en: "Signing and audit confirmed." },
  "signer.signFailed": { severity: "error", de: "Signierung fehlgeschlagen.", en: "Signing failed." },
  "signer.approvalRecorded": { severity: "info", de: "Automatische Freigabe und Audit bestätigt.", en: "Automatic approval and audit confirmed." },
  "signer.stepStarted": { severity: "info", de: "Signaturschritt gestartet.", en: "Signing step started." },
  "signer.stepCompleted": { severity: "info", de: "Signaturschritt abgeschlossen.", en: "Signing step completed." },
  "signer.artifactReused": { severity: "info", de: "Vorhandenes Artefakt wird erneut geprüft; keine neue Signatur erzeugt.", en: "Existing artifact is being reverified; no new signature created." },
  "signer.phaseStarted": { severity: "info", de: "Worker-Phase gestartet.", en: "Worker phase started." },
  "signer.phaseCompleted": { severity: "info", de: "Worker-Phase beendet; geprüfte Einträge und Fehler siehe Details.", en: "Worker phase ended; see details for inspected items and failures." },
  "signer.mailStarted": { severity: "info", de: "E-Mail-Sendeversuch mit dauerhaftem Startbeleg begonnen.", en: "Email dispatch started with a durable attempt receipt." },
  "signer.mailAccepted": { severity: "info", de: "E-Mail vom Transport angenommen und quittiert; Zustellung nicht bestätigt.", en: "Email accepted by transport and receipted; delivery is not confirmed." },
  "signer.mailRejected": { severity: "error", de: "E-Mail nicht angenommen; bestätigten Wiederholungszeitpunkt beachten.", en: "Email not accepted; observe the confirmed retry delay." },
  "signer.mailUnconfirmed": { severity: "error", de: "E-Mail-Ausgang unklar; automatischer Neuversand gesperrt. Transportablauf anhand der Request-ID prüfen.", en: "Email outcome uncertain; automatic resend blocked. Check transport trace using the request ID." },
  "signer.retry": { severity: "warning", de: "Signaturauftrag wird erneut versucht.", en: "Signing request will be retried." },
  "signer.quarantined": { severity: "error", de: "Signaturauftrag in die Poison-Queue verschoben.", en: "Signing request moved to the poison queue." },
  "signer.mailFailed": { severity: "error", de: "E-Mail-Vorgang nicht bestätigt; Signaturen bleiben unverändert.", en: "Email operation unconfirmed; signatures remain unchanged." },
  "signer.timeBudget": { severity: "warning", de: "Zeitbudget erreicht; offene Aufträge bleiben für den nächsten Lauf erhalten.", en: "Time budget reached; pending work is retained for the next run." },
  "scanners.transition": { severity: "info", de: "Scanner-Update: Audit-Ereignis gespeichert.", en: "Scanner update: audit event persisted." },
  "scanners.failed": { severity: "error", de: "Scanner-Update nicht abgeschlossen. Azure-Build anhand der Build-ID prüfen.", en: "Scanner update did not complete. Check the Azure build using its build ID." },
  "scanners.leaseLost": { severity: "error", de: "Scanner-Update-Sperre konnte nicht erneuert werden.", en: "Scanner update lease could not be renewed." },
  "scanners.reconcileFailed": { severity: "error", de: "Scanner-Updateabgleich ist nicht verfügbar.", en: "Scanner update reconciliation is unavailable." },
};

export const operationalContextSchema = z.object({
  correlationId: z.uuid().optional(),
  executionId: z.uuid().optional(),
  stage: operationalStageSchema.optional(),
  runId: z.string().regex(/^[a-zA-Z0-9-]{1,128}$/).optional(),
  scanner: scannerNameSchema.optional(),
  version: scannerVersionSchema.optional(),
  durationMs: z.number().int().nonnegative().optional(),
  itemCount: z.number().int().nonnegative().optional(),
  failureCount: z.number().int().nonnegative().optional(),
  findingCount: z.number().int().nonnegative().optional(),
  attempt: z.number().int().positive().optional(),
  retryAfterSeconds: z.number().int().nonnegative().optional(),
  requestId: z.uuid().optional(),
  approvalMode: z.enum(["MANUAL", "AUTOMATIC"]).optional(),
  decision: z.enum(["APPROVE", "DENY"]).optional(),
  signatureFormat: z.enum(["AUTHENTICODE", "DETACHED"]).optional(),
  timestampStatus: z.enum(["GRANTED", "FAILED"]).optional(),
  notification: z.enum(["approval", "signed", "denied", "test"]).optional(),
  emailProvider: z.enum(["none", "exchange", "smtp"]).optional(),
  transportStatus: z.number().int().min(100).max(599).optional(),
  failure: z.enum(["validation", "authentication", "authorization", "not-found", "throttled", "timeout", "dependency", "certificate", "uncertain", "unknown"]).optional(),
  failureCode: z.enum(["ENOTFOUND", "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EPIPE", "ABORT_ERR",
    "BlobNotFound", "AuthorizationPermissionMismatch", "AuthenticationFailed", "LeaseLost", "LeaseIdMismatchWithBlobOperation",
    "authentication", "timeout", "transport", "http", "refusal", "truncated", "invalid_response", "invalid_result",
    "invalid_json", "invalid_schema", "incomplete_scanners", "risk_inconsistent",
    "invalid_line", "redacted_line", "excerpt_mismatch", "insufficient_evidence"]).optional(),
  httpStatus: z.number().int().min(100).max(599).optional(),
}).strict();
export const operationalEventSchema = operationalContextSchema.extend({
  codesigningOperations: z.literal(1),
  occurredAt: z.iso.datetime(),
  code: operationalCodeSchema,
  component: operationalComponentSchema,
  severity: operationalSeveritySchema,
}).strict().refine(event => event.code.startsWith(`${event.component}.`), "Operational component does not match event.");
export const operationalQuerySchema = z.object({
  hours: z.enum(["1", "6", "24", "168"]).default("24"),
  component: operationalComponentSchema.or(z.literal("all")).default("all"),
  severity: operationalSeveritySchema.or(z.literal("all")).default("all"),
  correlationId: z.uuid().optional(),
}).strict();
export const operationalViewSchema = z.object({
  configured: z.boolean(), checkedAt: z.iso.datetime(), truncated: z.boolean(),
  entries: z.array(operationalEventSchema).max(200),
}).strict().refine(view => view.configured || (!view.entries.length && !view.truncated));
export type OperationalQuery = z.infer<typeof operationalQuerySchema>;
export type OperationalContext = z.infer<typeof operationalContextSchema>;
export type OperationalEvent = z.infer<typeof operationalEventSchema>;
export type OperationalView = z.infer<typeof operationalViewSchema>;
