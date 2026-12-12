import { createHash, randomUUID } from "node:crypto";
import { logOperational } from "../operations.js";
import type { OperationalContext } from "../operational-models.js";
import { z } from "zod";
import { actorSchema, type CloudActor } from "./auth.js";
import { CloudService, eventSchema, manifestSchema, PilotForbiddenError, PilotInputError, PilotNotFoundError } from "./service.js";
import { isMissingBlob, type AnalysisStore, type Container } from "./store.js";
import { ratingPolicyVersionSchema } from "./security-rating.js";
import { automaticSigningModeSchema, isAutomaticallyApprovableRisk, resolveAutomaticSigningMode,
  securityRiskLevels, type AutomaticSigningMode } from "../risk-levels.js";
import { releaseAuditSchema, timestampOutcomeSchema, type ReleaseView, type TimestampOutcome } from "../release-models.js";
import { staticReportPath } from "./static-analysis.js";
import { isAllowedFileName, isPowerShellFileName } from "../models.js";
import { verifyDetachedSignature } from "../signing/detached.js";
import { PolicyUnavailableError, type AccessPolicyReader } from "./access-policy.js";
import type { ReleaseEmailOutcome, ReleasePendingApproval } from "../email-models.js";
import type { WorkerEventSink } from "../workers/events.js";

const hashSchema = z.string().regex(/^[a-f0-9]{64}$/);
export const digest = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const encode = (value: unknown) => Buffer.from(JSON.stringify(value), "utf8");
export class ReleaseConflictError extends Error {}
export class ReleaseUnavailableError extends Error {}
/** Signing stops because the bound or selected certificate is unusable; the message is safe to show and audit. */
export class SigningCertificateError extends Error {}
const genericSigningFailure = "Signaturdienst fehlgeschlagen. Keine Freigabe eines unbestaetigten Downloads.";
export interface ApprovalCertificateCheck { assertNotExpired(name: string, stage: "Approval"): Promise<unknown> }
export const incompleteAnalysisStages = ["staticAnalysis", "secretScan", "securityAssessment"] as const;
export const decisionRequestSchema = z.object({
  action: z.enum(["APPROVE", "DENY"]), sourceSha256: hashSchema, evidenceSha256: hashSchema,
  comment: z.string().trim().min(1).max(2000),
  acknowledgeIncompleteAnalysis: z.literal(true).optional(),
}).strict();
export const decisionSchema = z.object({
  id: z.uuid(), submissionId: z.uuid(), sourceSha256: hashSchema, evidenceSha256: hashSchema,
  policyVersion: ratingPolicyVersionSchema, risk: z.enum(securityRiskLevels).optional(),
  incompleteAnalysis: z.array(z.enum(incompleteAnalysisStages)).min(1).max(3).optional(),
  action: z.enum(["APPROVE", "DENY"]), mode: z.enum(["AUTOMATIC", "MANUAL"]),
  automaticSigningMode: automaticSigningModeSchema.optional(),
  actor: actorSchema, comment: z.string().min(1).max(2000), decidedAt: z.iso.datetime(),
}).strict().superRefine((value, context) => {
  if (value.mode === "AUTOMATIC" ? value.action !== "APPROVE"
    || !isAutomaticallyApprovableRisk(value.risk, value.automaticSigningMode ?? "medium") || value.actor.roles.length !== 0
    || value.incompleteAnalysis : !value.actor.roles.includes("Approver") || value.automaticSigningMode !== undefined) {
    context.addIssue({ code: "custom", message: "Ungueltige Freigabeidentitaet." });
  }
  if (!value.risk && !value.incompleteAnalysis) context.addIssue({ code: "custom", message: "Freigabe ohne Risikostufe nur bei dokumentierter unvollstaendiger Analyse." });
});
export const signingCertificateSchema = z.object({
  name: z.string().min(1), certificateId: z.url(), keyId: z.url(), der: z.string().min(1),
  thumbprint: z.string().regex(/^[A-F0-9]{64}$/), expiresAt: z.iso.datetime(),
}).strict();
export type SigningCertificate = z.infer<typeof signingCertificateSchema>;
const intentSchema = z.object({
  submissionId: z.uuid(), decisionId: z.uuid(), evidenceSha256: hashSchema, sourceSha256: hashSchema,
  certificate: signingCertificateSchema, workerPrincipalId: z.uuid(), startedAt: z.iso.datetime(),
  signatureFormat: z.enum(["AUTHENTICODE", "DETACHED"]).default("AUTHENTICODE"),
}).strict();
const signedResultSchema = intentSchema.extend({ artifactSha256: hashSchema, signedAt: z.iso.datetime(),
  timestamp: timestampOutcomeSchema.optional() }).strict();
/** A signer may report the time-stamp outcome alongside the signed bytes; a plain Buffer means no time stamp was requested. */
export type SignedArtifact = Buffer | { bytes: Buffer; timestamp?: TimestampOutcome };
export const artifactBytes = (output: SignedArtifact): Buffer => Buffer.isBuffer(output) ? output : output.bytes;
export interface ScriptSigner {
  /** Without `certificateId` the valid certificate with the latest expiry is used; otherwise exactly that certificate or an error. */
  selectCertificate(certificateId?: string): Promise<SigningCertificate>;
  sign(original: Buffer, certificate: SigningCertificate, signal: AbortSignal, filename?: string, timestampUrl?: string): Promise<SignedArtifact>;
  verify(original: Buffer, signed: Buffer, certificate: SigningCertificate, signal: AbortSignal, filename?: string): Promise<void>;
}
const signatureFormat = (filename: string) => isPowerShellFileName(filename) ? "AUTHENTICODE" : "DETACHED";
const artifactPath = (id: string, format: string) => `${id}/${format === "AUTHENTICODE" ? "script.ps1" : "signature.json"}`;
type Decision = z.infer<typeof decisionSchema>;
type ReleaseAction = "approval.started" | "approval.automatic" | "approval.approved" | "approval.denied"
  | "signing.started" | "signing.completed" | "signing.failed" | "artifact.downloaded";
const sequence: Record<ReleaseAction, number> = {
  "approval.started": 20, "approval.automatic": 21, "approval.approved": 21, "approval.denied": 21,
  "signing.started": 30, "signing.failed": 31, "signing.completed": 32, "artifact.downloaded": 40,
};

export class ReleaseService {
  workerEvents: WorkerEventSink | undefined;
  constructor(readonly cloud: CloudService, readonly store: AnalysisStore, readonly certificates?: ApprovalCertificateCheck,
    readonly policies?: AccessPolicyReader) {}

  private async automaticSigningMode(): Promise<AutomaticSigningMode> {
    if (!this.policies) return "medium";
    const snapshot = await this.policies.read();
    if (snapshot.warning) throw new PolicyUnavailableError("Signatureinstellungen sind nicht bestaetigt. Administration pruefen.");
    return resolveAutomaticSigningMode(snapshot.groups);
  }

  private async optional(container: Container, path: string): Promise<Buffer | undefined> {
    try { return await this.store.get(container, path); }
    catch (error) { if (isMissingBlob(error)) return undefined; throw error; }
  }
  /**
   * Bind the policy, original, serialized reports and risk into one decision digest.
   * Preserve this encoding for existing records: even cosmetic rewrites can invalidate approvals.
   */
  private async evidence(id: string, actor: CloudActor) {
    const submission = await this.cloud.getSubmission(id, actor);
    if (!("manifest" in submission) || !submission.manifest) throw new ReleaseConflictError("Manifest nicht bestaetigt.");
    const manifest = submission.manifest;
    if (manifest.submitter.tenantId !== actor.tenantId) throw new PilotForbiddenError("Kein mandantenuebergreifender Zugriff.");
    const stageStates = Object.fromEntries(incompleteAnalysisStages.map(stage => {
      const value: unknown = Reflect.get(submission, stage);
      const state = typeof value === "object" && value !== null && "state" in value ? value.state : undefined;
      return [stage, state];
    }));
    const incompleteAnalysis = incompleteAnalysisStages.filter(stage => stageStates[stage] === "FAILED");
    const rating = "securityRating" in submission ? submission.securityRating : undefined;
    // A confirmed technical AI failure may still be approved manually; unconfirmed evidence never.
    const failedAssessment = !manifest.fullFileAnalysis && rating?.state === "FAILED" && stageStates.securityAssessment === "FAILED"
      && incompleteAnalysisStages.every(stage => stageStates[stage] === "COMPLETED" || stageStates[stage] === "FAILED");
    if (submission.status !== "STORED" || !rating || !((rating.state === "COMPLETED" && rating.risk) || failedAssessment)
      || !isAllowedFileName(manifest.filename) || !manifest.staticAnalysis) {
      return { submission, manifest, risk: undefined, evidenceSha256: undefined, policyVersion: undefined, incompleteAnalysis: [], analysisComplete: false };
    }
    const reports = await Promise.all([staticReportPath(id, manifest.staticAnalysis), `${id}/gitleaks.json`, `${id}/security-assessment.json`]
      .map(path => this.store.get("reports", path)));
    const policyVersion = rating.policyVersion;
    const risk = rating.state === "COMPLETED" ? rating.risk : undefined;
    const evidenceSha256 = digest(encode({ policyVersion, sourceSha256: manifest.sha256, reports: reports.map(digest), risk }));
    return { submission, manifest, risk, evidenceSha256, policyVersion, incompleteAnalysis,
      analysisComplete: incompleteAnalysisStages.every(stage => stageStates[stage] === "COMPLETED") };
  }
  private async automaticApprovalMode(evidence: Awaited<ReturnType<ReleaseService["evidence"]>>): Promise<AutomaticSigningMode | undefined> {
    if (!evidence.analysisComplete || !evidence.evidenceSha256 || !evidence.risk) return undefined;
    const mode = await this.automaticSigningMode();
    return isAutomaticallyApprovableRisk(evidence.risk, mode) ? mode : undefined;
  }
  private async decision(id: string): Promise<Decision | undefined> {
    const bytes = await this.optional("decisions", `${id}/decision.json`);
    const decision = bytes ? decisionSchema.parse(JSON.parse(bytes.toString("utf8"))) : undefined;
    if (decision && decision.submissionId !== id) throw new Error("Freigabe-GUID stimmt nicht ueberein.");
    return decision;
  }
  private checkDecision(decision: Decision, evidence: Awaited<ReturnType<ReleaseService["evidence"]>>): void {
    if (decision.sourceSha256 !== evidence.manifest.sha256 || decision.evidenceSha256 !== evidence.evidenceSha256
      || decision.risk !== evidence.risk || decision.policyVersion !== evidence.policyVersion) {
      throw new ReleaseConflictError("Freigabe passt nicht zu den bestaetigten Analyseergebnissen.");
    }
  }
  private completionAction(decision: Decision): ReleaseAction {
    return decision.mode === "AUTOMATIC" ? "approval.automatic" : decision.action === "APPROVE" ? "approval.approved" : "approval.denied";
  }
  private auditPath(decision: Decision, action: ReleaseAction) { return `${decision.submissionId}/release/${action}-${decision.id}.json`; }
  private async audit(decision: Decision, action: ReleaseAction, actor: CloudActor = decision.actor,
    extra: Partial<z.infer<typeof releaseAuditSchema>> = {}): Promise<void> {
    const release = releaseAuditSchema.parse({ decisionId: decision.id, decisionSha256: digest(encode(decision)),
      evidenceSha256: decision.evidenceSha256, mode: decision.mode, automaticSigningMode: decision.automaticSigningMode,
      decision: decision.action, comment: decision.comment, ...extra });
    const event = eventSchema.parse({ id: randomUUID(), submissionId: decision.submissionId, occurredAt: new Date().toISOString(),
      actor, sha256: decision.sourceSha256, action, sequence: sequence[action], release });
    const path = this.auditPath(decision, action);
    await this.store.putIfAbsent("audit", path, encode(event));
    const actual = eventSchema.parse(JSON.parse((await this.store.get("audit", path)).toString("utf8")));
    if (actual.action !== action || actual.sha256 !== decision.sourceSha256
      || actual.actor.objectId !== actor.objectId || actual.actor.tenantId !== actor.tenantId
      || JSON.stringify(actual.release) !== JSON.stringify(release)) throw new Error("Freigabe-Audit widerspruechlich.");
    if (action === "approval.automatic" || action === "approval.approved" || action === "approval.denied") {
      logOperational(decision.mode === "AUTOMATIC" ? "signer.approvalRecorded" : "web.approvalRecorded", {
        correlationId: decision.submissionId, stage: "approval", approvalMode: decision.mode, decision: decision.action,
      });
    }
  }
  private async confirmed(decision: Decision): Promise<boolean> {
    const bytes = await this.optional("audit", this.auditPath(decision, this.completionAction(decision)));
    if (!bytes) return false;
    const event = eventSchema.parse(JSON.parse(bytes.toString("utf8")));
    return event.submissionId === decision.submissionId && event.sha256 === decision.sourceSha256
      && event.action === this.completionAction(decision) && event.actor.objectId === decision.actor.objectId
      && event.actor.tenantId === decision.actor.tenantId && event.release?.decisionId === decision.id
      && event.release.decisionSha256 === digest(encode(decision)) && event.release.evidenceSha256 === decision.evidenceSha256
      && event.release.decision === decision.action && event.release.comment === decision.comment && event.release.mode === decision.mode
      && event.release.automaticSigningMode === decision.automaticSigningMode;
  }

  async decide(id: string, actor: CloudActor, input: z.infer<typeof decisionRequestSchema>) {
    if (!actor.roles.includes("Approver")) throw new PilotForbiddenError("Rolle Approver erforderlich.");
    const evidence = await this.evidence(id, actor);
    if (!evidence.evidenceSha256) throw new ReleaseConflictError("Zuerst vollstaendige, bestaetigte Analysen abwarten.");
    if (input.sourceSha256 !== evidence.manifest.sha256 || input.evidenceSha256 !== evidence.evidenceSha256) {
      throw new ReleaseConflictError("Analyseansicht veraltet. Ergebnisse neu laden.");
    }
    if (input.action === "APPROVE" && evidence.incompleteAnalysis.length && input.acknowledgeIncompleteAnalysis !== true) {
      throw new ReleaseConflictError("Analyse wurde durch einen Fehler abgebrochen. Approval erfordert die ausdrueckliche Bestaetigung der Warnung.");
    }
    const previous = await this.decision(id);
    const binding = evidence.manifest.checkIn?.certificate;
    if (!previous && input.action === "APPROVE" && binding) await this.certificates?.assertNotExpired(binding.certificateName, "Approval");
    const candidate = previous ?? decisionSchema.parse({ id: randomUUID(), submissionId: id, sourceSha256: input.sourceSha256,
      evidenceSha256: input.evidenceSha256, policyVersion: evidence.policyVersion, risk: evidence.risk,
      ...(evidence.incompleteAnalysis.length ? { incompleteAnalysis: evidence.incompleteAnalysis } : {}), action: input.action,
      mode: "MANUAL", actor, comment: input.comment, decidedAt: new Date().toISOString() });
    this.checkDecision(candidate, evidence);
    if (candidate.mode !== "MANUAL" || candidate.actor.objectId !== actor.objectId || candidate.actor.tenantId !== actor.tenantId
      || candidate.action !== input.action || candidate.comment !== input.comment) throw new ReleaseConflictError("Bereits anders entschieden.");
    await this.audit(candidate, "approval.started");
    const publish = await this.workerEvents?.prepare("signing-decision", id);
    await this.store.putIfAbsent("decisions", `${id}/decision.json`, encode(candidate));
    const actual = await this.decision(id);
    if (!actual || actual.id !== candidate.id) throw new ReleaseConflictError("Eine andere Entscheidung wurde zuerst gespeichert.");
    await this.audit(candidate, this.completionAction(candidate));
    await publish?.();
    return this.getSubmission(id, actor);
  }

  async getSubmission(id: string, actor: CloudActor) {
    const evidence = await this.evidence(id, actor);
    const decision = await this.decision(id);
    const automatic = !decision && await this.automaticApprovalMode(evidence);
    const view: ReleaseView = { state: evidence.evidenceSha256 ? automatic ? "QUEUED" : "AWAITING_APPROVAL" : "AWAITING_ANALYSIS",
      sourceSha256: evidence.manifest.sha256, downloadAvailable: false,
      signatureFormat: signatureFormat(evidence.manifest.filename),
      ...(evidence.evidenceSha256 ? { evidenceSha256: evidence.evidenceSha256 } : {}),
      ...(evidence.risk ? { risk: evidence.risk } : {}),
      ...(evidence.incompleteAnalysis.length ? { incompleteAnalysis: evidence.incompleteAnalysis } : {}) };
    if (decision) {
      this.checkDecision(decision, evidence);
      Object.assign(view, { decision: decision.action, mode: decision.mode, comment: decision.comment, decidedAt: decision.decidedAt,
        ...(decision.automaticSigningMode ? { automaticSigningMode: decision.automaticSigningMode } : {}),
        ...(decision.mode === "MANUAL" && decision.actor.displayName ? { approverName: decision.actor.displayName } : {}) });
      view.state = !await this.confirmed(decision) ? "UNCERTAIN" : decision.action === "DENY" ? "DENIED" : "QUEUED";
      if (view.state === "QUEUED") {
        const result = await this.result(decision);
        if (result) {
          view.state = "SIGNED"; view.certificateName = result.certificate.name; view.signedSha256 = result.artifactSha256;
          if (result.timestamp) view.timestamp = result.timestamp;
          view.downloadAvailable = actor.tenantId === evidence.manifest.submitter.tenantId && actor.objectId === evidence.manifest.submitter.objectId
            && actor.roles.includes("Submitter");
        } else {
          const failure = await this.optional("audit", this.auditPath(decision, "signing.failed"));
          if (failure) {
            const reason = eventSchema.parse(JSON.parse(failure.toString("utf8"))).release?.error;
            view.state = "FAILED";
            view.message = reason && reason !== genericSigningFailure ? reason
              : "Signierung fehlgeschlagen; kein bestaetigter Download. Signaturdienst und Audit pruefen.";
          } else if (await this.optional("signed", `${id}/result.json`)) {
            view.state = "UNCERTAIN";
          } else if (await this.optional("decisions", `${id}/signing-intent.json`)) view.state = "SIGNING";
        }
      }
    }
    const workflow = "workflow" in evidence.submission ? evidence.submission.workflow : undefined;
    return { ...evidence.submission, release: view, ...(workflow ? { workflow: { ...workflow,
      approval: view.state === "DENIED" ? "error" : decision && view.state !== "UNCERTAIN" ? "complete"
        : view.state === "AWAITING_APPROVAL" ? "active" : view.state === "UNCERTAIN" ? "uncertain" : "pending",
      signing: view.state === "SIGNED" ? "complete" : view.state === "FAILED" ? "error" : view.state === "SIGNING" || view.state === "QUEUED" ? "active"
        : view.state === "UNCERTAIN" ? "uncertain" : "pending",
    } } : {}) };
  }

  /** `pending`: only approvals still awaiting a decision (Approver); `all`: every check-in, read-only (Auditor), optionally filtered. */
  async list(actor: CloudActor, continuationToken?: string, scope: "pending" | "all" = "pending", search?: string) {
    if (scope === "pending" && !actor.roles.includes("Approver")) throw new PilotForbiddenError("Rolle Approver erforderlich.");
    if (scope === "all" && !actor.roles.includes("Audit.Reader")) throw new PilotForbiddenError("Rolle Audit.Reader erforderlich.");
    const needle = scope === "all" ? search?.trim().toLowerCase() || undefined : undefined;
    const items = [];
    let token: string | null | undefined = continuationToken;
    // Filtering can leave storage pages empty; read a bounded number of pages so the list does not look finished early.
    const maxPages = scope === "pending" ? 8 : needle ? 40 : 1;
    for (let pages = 0; pages < maxPages; pages++) {
      const page = await this.store.listPage("manifests", "", 25, token ?? undefined);
      for (const path of page.paths) {
        const id = z.uuid().parse(path.replace(/\.json$/, ""));
        const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", path)).toString("utf8")));
        if (path !== `${manifest.id}.json`) throw new Error("Manifest-GUID stimmt nicht mit dem Blob-Pfad ueberein.");
        if (manifest.submitter.tenantId.toLowerCase() !== actor.tenantId.toLowerCase()) continue;
        if (needle && !manifest.filename.toLowerCase().includes(needle) && manifest.id !== needle) continue;
        const value = await this.getSubmission(id, actor);
        if (scope === "pending" && value.release.state !== "AWAITING_APPROVAL") continue;
        items.push({ id, filename: value.manifest.filename, submittedAt: value.manifest.submittedAt, release: value.release });
      }
      token = page.continuationToken;
      if (!token || (scope === "pending" ? items.length > 0 : items.length >= 25)) break;
    }
    return { items, continuationToken: token };
  }

  async isReady(): Promise<boolean> {
    try {
      await Promise.all([this.store.listPage("decisions", "", 1), this.store.listPage("signed", "", 1)]);
      return true;
    } catch (error) {
      logOperational("web.requestFailed", {}, error);
      return false;
    }
  }

  private async result(decision: Decision) {
    const bytes = await this.optional("signed", `${decision.submissionId}/result.json`);
    if (!bytes) return undefined;
    const result = signedResultSchema.parse(JSON.parse(bytes.toString("utf8")));
    const intent = intentSchema.parse(JSON.parse((await this.store.get("decisions", `${decision.submissionId}/signing-intent.json`)).toString("utf8")));
    const auditBytes = await this.optional("audit", this.auditPath(decision, "signing.completed"));
    if (!auditBytes) return undefined;
    const event = eventSchema.parse(JSON.parse(auditBytes.toString("utf8")));
    if (result.submissionId !== decision.submissionId || result.decisionId !== decision.id || result.sourceSha256 !== decision.sourceSha256
      || result.evidenceSha256 !== decision.evidenceSha256 || JSON.stringify(intent.certificate) !== JSON.stringify(result.certificate)
      || intent.workerPrincipalId !== result.workerPrincipalId || intent.decisionId !== decision.id || intent.submissionId !== decision.submissionId
      || intent.sourceSha256 !== decision.sourceSha256 || intent.evidenceSha256 !== decision.evidenceSha256 || intent.startedAt !== result.startedAt
      || event.action !== "signing.completed" || event.sha256 !== decision.sourceSha256 || event.release?.resultSha256 !== digest(bytes)
      || event.release.artifactSha256 !== result.artifactSha256 || event.release.decisionSha256 !== digest(encode(decision))
      || event.release.evidenceSha256 !== decision.evidenceSha256 || event.release.workerPrincipalId !== result.workerPrincipalId
      || event.release.certificateThumbprint !== result.certificate.thumbprint || event.actor.objectId !== result.workerPrincipalId
      || event.actor.tenantId !== decision.actor.tenantId || event.actor.roles.length !== 0 || event.release.mode !== decision.mode
      || event.release.decision !== decision.action || event.release.comment !== decision.comment) throw new Error("Signaturnachweise widerspruechlich.");
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${decision.submissionId}.json`)).toString("utf8")));
    if (manifest.id !== decision.submissionId || manifest.sha256 !== decision.sourceSha256
      || result.signatureFormat !== signatureFormat(manifest.filename) || intent.signatureFormat !== result.signatureFormat) {
      throw new Error("Signaturformat passt nicht zur Einreichung.");
    }
    const artifact = await this.store.get("signed", artifactPath(decision.submissionId, result.signatureFormat));
    if (digest(artifact) !== result.artifactSha256) throw new Error("Signierte Datei entspricht nicht dem Audit.");
    if (result.signatureFormat === "DETACHED") {
      const original = await this.store.get("uploads", `${decision.submissionId}/original`);
      if (digest(original) !== decision.sourceSha256) throw new Error("Original entspricht nicht der Freigabe.");
      verifyDetachedSignature(original, artifact, result.certificate);
    }
    return result;
  }
  async pendingApproval(id: string, tenantId: string): Promise<ReleasePendingApproval | undefined> {
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${z.uuid().parse(id)}.json`)).toString("utf8")));
    if (manifest.id !== id || manifest.submitter.tenantId !== tenantId) throw new PilotForbiddenError("Falscher Benachrichtigungsmandant.");
    const view = await this.getSubmission(id, manifest.submitter);
    if (view.release.state !== "AWAITING_APPROVAL") return undefined;
    return { submissionId: id, tenantId, sourceSha256: manifest.sha256, filename: manifest.filename,
      submittedAt: manifest.submittedAt, risk: view.release.risk };
  }

  async notificationOutcome(id: string, tenantId: string, after: string): Promise<ReleaseEmailOutcome | undefined> {
    const decision = await this.decision(id);
    if (!decision) return undefined;
    if (decision.actor.tenantId !== tenantId) throw new PilotForbiddenError("Falscher Benachrichtigungsmandant.");
    const action = decision.action === "DENY" ? "approval.denied" : "signing.completed";
    const bytes = await this.optional("audit", this.auditPath(decision, action));
    if (!bytes) return undefined;
    const completion = eventSchema.parse(JSON.parse(bytes.toString("utf8")));
    if (Date.parse(completion.occurredAt) <= Date.parse(after)) return undefined;
    if (!await this.confirmed(decision)) return undefined;
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${id}.json`)).toString("utf8")));
    if (manifest.id !== id || manifest.submitter.tenantId !== tenantId) throw new PilotForbiddenError("Falscher Benachrichtigungsmandant.");
    this.checkDecision(decision, await this.evidence(id, manifest.submitter));
    const result = decision.action === "APPROVE" ? await this.result(decision) : undefined;
    if (decision.action === "APPROVE" && !result) return undefined;
    return {
      submissionId: id, decisionId: decision.id, sourceSha256: manifest.sha256,
      filename: manifest.filename, submittedAt: manifest.submittedAt, completedAt: completion.occurredAt,
      tenantId, requestorId: manifest.submitter.objectId, outcome: result ? "SIGNED" : "DENIED",
      signatureFormat: result?.signatureFormat, mode: decision.mode, approverId: decision.actor.objectId,
      approverName: decision.actor.displayName, comment: decision.comment,
    };
  }

  async download(id: string, actor: CloudActor, part: "signed" | "original" = "signed") {
    const evidence = await this.evidence(id, actor);
    if (!actor.roles.includes("Submitter") || actor.objectId !== evidence.manifest.submitter.objectId
      || actor.tenantId !== evidence.manifest.submitter.tenantId) throw new PilotForbiddenError("Download nur fuer den urspruenglichen Requestor.");
    const decision = await this.decision(id);
    if (!decision) throw new PilotNotFoundError("Noch keine signierte Datei verfuegbar.");
    this.checkDecision(decision, evidence);
    if (decision.action !== "APPROVE" || !await this.confirmed(decision) || !await this.result(decision)) {
      throw new ReleaseConflictError("Keine vollstaendig auditierte Signierung vorhanden.");
    }
    // One immutable receipt per requestor avoids unbounded audit growth on repeated downloads.
    await this.audit(decision, "artifact.downloaded", actor);
    const result = await this.result(decision);
    if (!result) throw new ReleaseConflictError("Signaturabschluss fehlt.");
    if (part === "original") {
      if (result.signatureFormat !== "DETACHED") throw new PilotNotFoundError("Separater Originaldownload nur bei separater Signatur.");
      const bytes = await this.store.get("uploads", `${id}/original`);
      if (digest(bytes) !== decision.sourceSha256) throw new Error("Originaldownload-Integritaetspruefung fehlgeschlagen.");
      return { bytes, filename: evidence.manifest.filename };
    }
    const bytes = await this.store.get("signed", artifactPath(id, result.signatureFormat));
    if (!result || digest(bytes) !== result.artifactSha256) throw new Error("Download-Integritaetspruefung fehlgeschlagen.");
    return { bytes, filename: result.signatureFormat === "AUTHENTICODE"
      ? evidence.manifest.filename.replace(/\.(ps1|psm1|psd1)$/i, extension => `.signed${extension.toLowerCase()}`) : `${evidence.manifest.filename}.sig.json` };
  }

  /**
   * Advance a confirmed release under a renewed per-submission lease.
   * Retries reuse immutable decisions/intents/artifacts, verify stored bytes and repair
   * missing completion evidence; they must not treat a queue signal as authorization.
   */
  async process(id: string, worker: CloudActor, signer: ScriptSigner): Promise<void> {
    if (worker.roles.length) throw new PilotInputError("Signaturdienst darf keine Benutzerrolle vortaeuschen.");
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${id}.json`)).toString("utf8")));
    if (manifest.id !== id || manifest.submitter.tenantId !== worker.tenantId) throw new Error("Falscher Signaturmandant.");
    const evidence = await this.evidence(id, manifest.submitter);
    if (!evidence.evidenceSha256) return;
    await this.store.putIfAbsent("decisions", `${id}/lock`, Buffer.alloc(0));
    const lease = await this.store.tryLease("decisions", `${id}/lock`);
    if (!lease) return;
    const controller = new AbortController();
    const heartbeat = setInterval(() => { void lease.renew().catch(error => controller.abort(error)); }, 15000);
    const verifyLease = async () => { controller.signal.throwIfAborted(); await lease.renew(); };
    let decision: Decision | undefined;
    const started = performance.now();
    const context: OperationalContext = { correlationId: id, stage: "approval", signatureFormat: signatureFormat(manifest.filename) };
    let stepStarted: number | undefined;
    const finishStep = () => {
      if (stepStarted !== undefined) logOperational("signer.stepCompleted", { ...context, durationMs: Math.round(performance.now() - stepStarted) });
    };
    const startStep = (stage: NonNullable<OperationalContext["stage"]>) => {
      finishStep(); context.stage = stage; stepStarted = performance.now();
      logOperational("signer.stepStarted", context);
    };
    try {
      decision = await this.decision(id);
      const automaticSigningMode = !decision ? await this.automaticApprovalMode(evidence) : undefined;
      if (automaticSigningMode) {
        if (!evidence.risk) throw new ReleaseConflictError("Automatische Freigabe erfordert eine bestaetigte Risikostufe.");
        const candidate = decisionSchema.parse({ id: randomUUID(), submissionId: id, sourceSha256: manifest.sha256,
          evidenceSha256: evidence.evidenceSha256, risk: evidence.risk, policyVersion: evidence.policyVersion, action: "APPROVE",
          mode: "AUTOMATIC", automaticSigningMode, actor: worker,
          comment: `Automatische Freigabe: ${evidence.risk.charAt(0).toLowerCase()}${evidence.risk.slice(1)}.`,
          decidedAt: new Date().toISOString() });
        await this.audit(candidate, "approval.started");
        await verifyLease();
        await this.store.putIfAbsent("decisions", `${id}/decision.json`, encode(candidate));
        decision = await this.decision(id);
        if (decision?.id === candidate.id) await this.audit(candidate, "approval.automatic");
      }
      if (!decision) return;
      this.checkDecision(decision, evidence);
      if (decision.mode === "AUTOMATIC" && !await this.confirmed(decision)) await this.audit(decision, "approval.automatic");
      if (decision.action !== "APPROVE" || !await this.confirmed(decision) || await this.result(decision)) return;
      context.approvalMode = decision.mode;
      logOperational("signer.signStarted", { ...context, stage: "signing" });
      startStep("certificateSelection");
      let intentBytes = await this.optional("decisions", `${id}/signing-intent.json`);
      if (!intentBytes) {
        const failure = await this.optional("audit", this.auditPath(decision, "signing.failed"));
        const reason = failure ? eventSchema.parse(JSON.parse(failure.toString("utf8"))).release?.error : undefined;
        if (reason && reason !== genericSigningFailure) return;
        intentBytes = encode(intentSchema.parse({ submissionId: id, decisionId: decision.id, sourceSha256: decision.sourceSha256,
          evidenceSha256: decision.evidenceSha256, certificate: await signer.selectCertificate(manifest.checkIn?.certificate?.certificateId),
          signatureFormat: signatureFormat(manifest.filename),
          workerPrincipalId: worker.objectId, startedAt: new Date().toISOString() }));
        await verifyLease();
        await this.store.putIfAbsent("decisions", `${id}/signing-intent.json`, intentBytes);
        intentBytes = await this.store.get("decisions", `${id}/signing-intent.json`);
      }
      const intent = intentSchema.parse(JSON.parse(intentBytes.toString("utf8")));
      if (intent.submissionId !== id || intent.decisionId !== decision.id || intent.sourceSha256 !== manifest.sha256
        || intent.evidenceSha256 !== evidence.evidenceSha256 || intent.workerPrincipalId !== worker.objectId
        || intent.signatureFormat !== signatureFormat(manifest.filename)) throw new Error("Signaturauftrag widerspruechlich.");
      await this.audit(decision, "signing.started", worker, { workerPrincipalId: worker.objectId, certificateThumbprint: intent.certificate.thumbprint });
      startStep("sourceVerification");
      const original = await this.store.get("uploads", `${id}/original`);
      if (digest(original) !== decision.sourceSha256) throw new Error("Original wurde veraendert.");
      const path = artifactPath(id, intent.signatureFormat);
      let signed = await this.optional("signed", path);
      let timestamp: TimestampOutcome | undefined;
      if (!signed) {
        startStep("signatureCreation");
        await verifyLease();
        const output = await signer.sign(original, intent.certificate, controller.signal, manifest.filename, manifest.checkIn?.timestampUrl);
        const artifact = Buffer.isBuffer(output) ? output : output.bytes;
        timestamp = Buffer.isBuffer(output) ? undefined : output.timestamp;
        if (timestamp) context.timestampStatus = timestamp.status;
        startStep("signatureVerification");
        await signer.verify(original, artifact, intent.certificate, controller.signal, manifest.filename);
        await verifyLease();
        startStep("artifactStorage");
        await this.store.putIfAbsent("signed", path, artifact);
        signed = await this.store.get("signed", path);
      } else {
        logOperational("signer.artifactReused", context);
      }
      startStep("signatureVerification");
      await signer.verify(original, signed, intent.certificate, controller.signal, manifest.filename);
      await verifyLease();
      startStep("signingAudit");
      const result = signedResultSchema.parse({ ...intent, artifactSha256: digest(signed), signedAt: new Date().toISOString(),
        ...(timestamp ? { timestamp } : {}) });
      await this.store.putIfAbsent("signed", `${id}/result.json`, encode(result));
      const resultBytes = await this.store.get("signed", `${id}/result.json`);
      const stored = signedResultSchema.parse(JSON.parse(resultBytes.toString("utf8")));
      if (stored.artifactSha256 !== digest(signed) || stored.decisionId !== decision.id) throw new Error("Signaturergebnis widerspruechlich.");
      if (stored.timestamp) context.timestampStatus = stored.timestamp.status;
      await this.audit(decision, "signing.completed", worker, { workerPrincipalId: worker.objectId, artifactSha256: stored.artifactSha256,
        resultSha256: digest(resultBytes), certificateThumbprint: intent.certificate.thumbprint,
        ...(stored.timestamp ? { timestamp: stored.timestamp } : {}) });
      finishStep();
      logOperational("signer.signCompleted", { ...context, stage: "signing", durationMs: Math.round(performance.now() - started) });
    } catch (error) {
      logOperational("signer.signFailed", { ...context, durationMs: Math.round(performance.now() - started),
        ...(error instanceof SigningCertificateError ? { failure: "certificate" } : {}) }, error);
      if (decision) await this.audit(decision, "signing.failed", worker, { workerPrincipalId: worker.objectId,
        error: error instanceof SigningCertificateError ? error.message.slice(0, 2000) : genericSigningFailure });
      // A certificate rejection is final for this submission; retrying every minute cannot succeed.
      if (decision && error instanceof SigningCertificateError) return;
      throw error;
    } finally { clearInterval(heartbeat); await lease.release(); }
  }
}
