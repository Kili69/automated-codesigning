import { z } from "zod";
import { timestampOutcomeSchema, timestampSummary } from "../release-models.js";
import { translate as t, browserLocale, browserLanguage, translateServiceMessage } from "../i18n.js";
import { riskLabel } from "./audit-results.js";

const auditActions = [
  "submission.started", "submission.stored", "analysis.completed", "submission.failed",
  "staticAnalysis.requested", "staticAnalysis.started", "staticAnalysis.completed", "staticAnalysis.failed",
  "secretScan.started", "secretScan.completed", "secretScan.failed",
  "securityAssessment.started", "securityAssessment.completed", "securityAssessment.failed",
  "approval.started", "approval.automatic", "approval.approved", "approval.denied",
  "signing.started", "signing.completed", "signing.failed", "artifact.downloaded",
] as const;
const auditEventSchema = z.object({
  id: z.uuid(),
  occurredAt: z.iso.datetime(),
  actor: z.object({
    objectId: z.uuid(),
    displayName: z.string().optional(),
    roles: z.array(z.string()).optional(),
  }).passthrough(),
  action: z.enum(auditActions),
  analysis: z.object({
    engine: z.string(),
    engineVersion: z.string(),
    findingCount: z.number().int().min(0).optional(),
    error: z.string().optional(),
  }).passthrough().optional(),
  release: z.object({
    decision: z.enum(["APPROVE", "DENY"]),
    mode: z.enum(["AUTOMATIC", "MANUAL"]),
    comment: z.string().optional(),
    error: z.string().optional(),
  }).passthrough().optional(),
}).passthrough();
const auditResponseSchema = z.object({ events: z.array(auditEventSchema).max(100) }).strict();
type AuditEvent = z.infer<typeof auditEventSchema>;
const decisionActions = new Set<string>(["approval.automatic", "approval.approved", "approval.denied"]);

export interface ApprovalAuditEntry {
  id: string;
  occurredAt: string;
  dateLabel: string;
  /** Date and time including seconds, e.g. "10.11.2026, 13:07:33". */
  timeLabel: string;
  /** Time since the first audited event, e.g. "+1 min 12 s". */
  elapsed: string;
  phase: AuditPhase;
  actor: string;
  action: string;
  summary: string;
  kind: "info" | "success" | "warning";
  details: string[];
}
export type AuditPhase = "Check-in" | "Analyse" | "Freigabe" | "Signierung" | "Download";
const actionLabels = (): Record<AuditEvent["action"], string> => ({
  "submission.started": t("Check-in begonnen", "Check-in started"),
  "submission.stored": t("Datei gespeichert", "File stored"),
  "analysis.completed": t("Analyse abgeschlossen", "Analysis completed"),
  "submission.failed": t("Check-in fehlgeschlagen", "Check-in failed"),
  "staticAnalysis.requested": t("Statische Analyse vorgemerkt", "Static analysis queued"),
  "staticAnalysis.started": t("Statische Analyse gestartet", "Static analysis started"),
  "staticAnalysis.completed": t("Statische Analyse abgeschlossen", "Static analysis completed"),
  "staticAnalysis.failed": t("Statische Analyse fehlgeschlagen", "Static analysis failed"),
  "secretScan.started": t("Secret-Scan gestartet", "Secret scan started"),
  "secretScan.completed": t("Secret-Scan abgeschlossen", "Secret scan completed"),
  "secretScan.failed": t("Secret-Scan fehlgeschlagen", "Secret scan failed"),
  "securityAssessment.started": t("KI-Sicherheitsbewertung gestartet", "AI security assessment started"),
  "securityAssessment.completed": t("KI-Sicherheitsbewertung abgeschlossen", "AI security assessment completed"),
  "securityAssessment.failed": t("KI-Sicherheitsbewertung fehlgeschlagen", "AI security assessment failed"),
  "approval.started": t("Freigabeentscheidung gestartet", "Approval decision started"),
  "approval.automatic": t("Automatische Freigabe dokumentiert", "Automatic approval recorded"),
  "approval.approved": t("Freigabe erteilt", "Approval granted"),
  "approval.denied": t("Freigabe abgelehnt", "Approval denied"),
  "signing.started": t("Signierung gestartet", "Signing started"),
  "signing.completed": t("Signierung abgeschlossen", "Signing completed"),
  "signing.failed": t("Signierung fehlgeschlagen", "Signing failed"),
  "artifact.downloaded": t("Signierte Datei heruntergeladen", "Signed file downloaded"),
});

const actionSummaries = (): Record<AuditEvent["action"], string> => ({
  "submission.started": t("Die Einreichung wurde entgegengenommen.", "The submission was received."),
  "submission.stored": t("Datei und Check-in-Angaben wurden gespeichert.", "The file and check-in details were stored."),
  "analysis.completed": t("Die Analyse wurde abgeschlossen.", "The analysis was completed."),
  "submission.failed": t("Die Einreichung konnte nicht sicher abgeschlossen werden.", "The submission could not be safely completed."),
  "staticAnalysis.requested": t("Die Prüfung durch PSScriptAnalyzer wurde vorgemerkt.", "The PSScriptAnalyzer check was queued."),
  "staticAnalysis.started": t("PSScriptAnalyzer prüft die Datei.", "PSScriptAnalyzer is checking the file."),
  "staticAnalysis.completed": t("Die Prüfung durch PSScriptAnalyzer ist abgeschlossen.", "The PSScriptAnalyzer check is complete."),
  "staticAnalysis.failed": t("Die Prüfung durch PSScriptAnalyzer ist fehlgeschlagen.", "The PSScriptAnalyzer check failed."),
  "secretScan.started": t("Die Datei wird auf enthaltene Secrets geprüft.", "The file is being checked for secrets."),
  "secretScan.completed": t("Die Prüfung auf Secrets ist abgeschlossen.", "The secret scan is complete."),
  "secretScan.failed": t("Die Prüfung auf Secrets ist fehlgeschlagen.", "The secret scan failed."),
  "securityAssessment.started": t("Die statische KI-Sicherheitsbewertung läuft.", "The static AI security assessment is running."),
  "securityAssessment.completed": t("Die statische KI-Sicherheitsbewertung ist abgeschlossen.", "The static AI security assessment is complete."),
  "securityAssessment.failed": t("Die statische KI-Sicherheitsbewertung ist fehlgeschlagen.", "The static AI security assessment failed."),
  "approval.started": t("Eine Freigabeentscheidung wird verarbeitet.", "An approval decision is being processed."),
  "approval.automatic": t("Die automatische Freigabe wurde im Audit festgehalten.", "The automatic approval was recorded in the audit."),
  "approval.approved": t("Ein Approver hat die Einreichung freigegeben.", "An approver approved the submission."),
  "approval.denied": t("Ein Approver hat die Einreichung abgelehnt.", "An approver denied the submission."),
  "signing.started": t("Der Signaturdienst verarbeitet die freigegebene Datei.", "The signing service is processing the approved file."),
  "signing.completed": t("Die Signierung wurde abgeschlossen.", "Signing was completed."),
  "signing.failed": t("Die Signierung ist fehlgeschlagen.", "Signing failed."),
  "artifact.downloaded": t("Ein Download der signierten Datei wurde protokolliert.", "A download of the signed file was recorded."),
});

function isWarning(action: AuditEvent["action"]): boolean {
  return action.endsWith(".failed") || action === "submission.failed" || action === "approval.denied";
}

function isSuccess(action: AuditEvent["action"]): boolean {
  return action.endsWith(".completed") || action === "submission.stored"
    || action === "approval.automatic" || action === "approval.approved" || action === "artifact.downloaded";
}

function phaseOf(action: AuditEvent["action"]): AuditPhase {
  if (action.startsWith("submission.")) return "Check-in";
  if (action.startsWith("approval.")) return "Freigabe";
  if (action.startsWith("signing.")) return "Signierung";
  if (action === "artifact.downloaded") return "Download";
  return "Analyse";
}

function elapsedLabel(milliseconds: number): string {
  const seconds = Math.max(0, Math.round(milliseconds / 1000));
  if (seconds < 60) return `+${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `+${minutes} min ${seconds % 60} s`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `+${hours} h ${minutes % 60} min`;
  return t(`+${Math.floor(hours / 24)} Tage ${hours % 24} h`, `+${Math.floor(hours / 24)} days ${hours % 24} h`);
}

const short = (value: unknown) => typeof value === "string" && value.length > 16 ? `${value.slice(0, 16)}…` : String(value);

export function approvalAuditView(value: unknown): { entries: ApprovalAuditEntry[]; rawJson: string } {
  const labels = actionLabels();
  const summaries = actionSummaries();
  const engineNames: Record<string, string> = { AzureAIFoundry: t("KI-Sicherheitsbewertung (Azure AI Foundry)", "AI security assessment (Azure AI Foundry)") };
  const { events } = auditResponseSchema.parse(value);
  const ordered = [...events].sort((a, b) =>
    (typeof a.sequence === "number" && typeof b.sequence === "number" ? a.sequence - b.sequence : 0)
    || Date.parse(a.occurredAt) - Date.parse(b.occurredAt));
  const start = Math.min(...ordered.map(event => Date.parse(event.occurredAt)));
  return {
    entries: ordered.map(event => {
      const details: string[] = [];
      if (event.release && decisionActions.has(event.action)) {
        details.push(t(`Entscheidung: ${event.release.decision === "APPROVE" ? "Freigegeben" : "Abgelehnt"} (${event.release.mode === "MANUAL" ? "manuell" : "automatisch"})`,
          `Decision: ${event.release.decision === "APPROVE" ? "Approved" : "Denied"} (${event.release.mode === "MANUAL" ? "manual" : "automatic"})`));
        if (event.release.comment) details.push(t(`Begründung: ${event.release.comment}`, `Reason: ${event.release.comment}`));
      }
      if (event.analysis) {
        details.push(t(`Prüfung: ${engineNames[event.analysis.engine] ?? event.analysis.engine} ${event.analysis.engineVersion}`, `Check: ${engineNames[event.analysis.engine] ?? event.analysis.engine} ${event.analysis.engineVersion}`));
        if (event.analysis.findingCount !== undefined) details.push(t(`Befunde: ${event.analysis.findingCount}`, `Findings: ${event.analysis.findingCount}`));
        if (typeof event.analysis.risk === "string") details.push(t(`Risikostufe: ${riskLabel(event.analysis.risk)}`, `Risk level: ${riskLabel(event.analysis.risk)}`));
      }
      if (event.release && typeof event.release.certificateThumbprint === "string") {
        details.push(t(`Zertifikat (SHA-256-Fingerabdruck): ${short(event.release.certificateThumbprint)}`, `Certificate (SHA-256 thumbprint): ${short(event.release.certificateThumbprint)}`));
      }
      if (event.release && typeof event.release.artifactSha256 === "string") {
        details.push(t(`Signierte Datei (SHA-256): ${short(event.release.artifactSha256)}`, `Signed file (SHA-256): ${short(event.release.artifactSha256)}`));
      }
      const stamp = event.release ? timestampOutcomeSchema.safeParse(event.release.timestamp) : undefined;
      if (stamp?.success) details.push(timestampSummary(stamp.data, browserLanguage())!);
      if (event.release?.error) details.push(translateServiceMessage(event.release.error));
      if (event.analysis?.error) details.push(t("Für diese Prüfung wurde ein Fehler protokolliert.", "An error was recorded for this check."));
      const engine = event.analysis ? engineNames[event.analysis.engine] ?? event.analysis.engine : undefined;
      const occurred = new Date(event.occurredAt);
      const service = event.action.startsWith("signing.") ? t("Signaturdienst", "Signing service")
        : event.release?.mode === "AUTOMATIC" && event.action.startsWith("approval.") ? t("Signaturdienst (automatische Freigabe)", "Signing service (automatic approval)") : t("Systemprozess", "System process");
      const person = event.actor.displayName || (event.actor.roles?.includes("Approver") ? t("Approver (Name nicht verfügbar)", "Approver (name unavailable)") : service);
      const byService = /^(staticAnalysis|secretScan|securityAssessment)\.(started|completed|failed)$/.test(event.action);
      return {
        id: event.id,
        occurredAt: event.occurredAt,
        dateLabel: occurred.toLocaleString(browserLocale(), { dateStyle: "medium", timeStyle: "short" }),
        timeLabel: occurred.toLocaleString(browserLocale(), { dateStyle: "medium", timeStyle: "medium" }),
        elapsed: elapsedLabel(occurred.getTime() - start),
        phase: phaseOf(event.action),
        actor: byService ? t(`Analysedienst (im Auftrag von ${person})`, `Analysis service (on behalf of ${person})`) : person,
        action: labels[event.action],
        summary: engine && event.action.startsWith("staticAnalysis.")
          ? summaries[event.action].replace("PSScriptAnalyzer", engine) : summaries[event.action],
        kind: isWarning(event.action) || (stamp?.success && stamp.data.status === "FAILED") ? "warning" : isSuccess(event.action) ? "success" : "info",
        details,
      };
    }),
    rawJson: JSON.stringify(ordered, null, 2),
  };
}