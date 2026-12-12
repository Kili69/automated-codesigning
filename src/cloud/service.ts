import { createHash, randomUUID } from "node:crypto";
import { logOperational } from "../operations.js";
import { z } from "zod";
import { actorSchema, type CloudActor } from "./auth.js";
import { reviewSchema, type Analyzer } from "./foundry.js";
import type { ObjectStore } from "./store.js";
import { isMissingBlob } from "./store.js";
import { MAX_FILE_BYTES, isAllowedFileName } from "../models.js";
import { MAX_DESCRIPTION_LENGTH, MAX_DEPARTMENT_LENGTH, checkInWorkflow, type CheckInListItem } from "../check-in.js";
import { analysisAuditSchema, staticEngineSchema, staticAnalysisFor, analysisRequestSchema, pendingAnalysisPath, staticReportPath, staticReportSchema, type StaticAnalysisState } from "./static-analysis.js";
import { secretAuditSchema, secretScanEngine, secretReportPath, secretReportSchema } from "./secret-scan.js";
import { assessmentAuditSchema, assessmentEngine, assessmentReportPath, assessmentReportSchema } from "./security-assessment.js";
import { rateSecurity } from "./security-rating.js";
import { releaseAuditSchema } from "../release-models.js";
import { certificateBindingSchema, timestampUrlSchema, analysisDeploymentSchema, type CertificateBinding } from "../admin-models.js";
import { baselineScannerVersions, scannerVersionsSchema, type ScannerVersions } from "../scanner-models.js";
import type { WorkerEventSink } from "../workers/events.js";

/** Resolves the certificate linked to the requestor's group; throws a PilotInputError subclass when check-in must stop. */
export interface CertificateBindingSource {
  resolve(actor: CloudActor): Promise<CertificateBinding | undefined>;
}
/** Current time-stamp authority from the administration; bound to each check-in. */
export interface TimestampSettings {
  timestampUrl(): Promise<string | undefined>;
}

export const checkInDetailsSchema = z.object({
  description: z.string().trim().min(1).max(MAX_DESCRIPTION_LENGTH),
  department: z.string().trim().min(1).max(MAX_DEPARTMENT_LENGTH).refine(value => !/[\r\n\u0000]/.test(value)),
}).strict();
export const manifestSchema = z.object({
  id: z.uuid(), filename: z.string(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  sizeBytes: z.number().int().min(1).max(MAX_FILE_BYTES), submittedAt: z.iso.datetime(),
  submitter: actorSchema,
  staticAnalysis: staticEngineSchema.optional(),
  scannerVersions: scannerVersionsSchema.optional(),
  secretScan: z.literal(secretScanEngine).optional(),
  securityAssessment: z.literal(assessmentEngine).optional(),
  fullFileAnalysis: z.literal(true).optional(),
  analysisDeployment: analysisDeploymentSchema.optional(),
  checkIn: checkInDetailsSchema.extend({
    requestorDisplayName: actorSchema.shape.displayName.unwrap(),
    storage: z.object({ container: z.literal("uploads"), blobName: z.string() }).strict(),
    certificate: certificateBindingSchema.optional(),
    timestampUrl: timestampUrlSchema.optional(),
  }).optional(),
}).strict();
type SubmissionManifest = z.infer<typeof manifestSchema>;
const reportSchema = z.object({
  submissionId: z.uuid(), sha256: z.string(), model: z.string(),
  deployment: z.string(), promptVersion: z.enum(["blob-review-v1", "blob-review-v2"]),
  analyzedAt: z.iso.datetime(), review: reviewSchema,
  mode: z.literal("cloud-pilot"), staticScannersRun: z.literal(false), signingAllowed: z.literal(false),
}).strict();
export const eventSchema = z.object({
  id: z.uuid(), submissionId: z.uuid(), occurredAt: z.iso.datetime(), actor: actorSchema,
  sha256: z.string(), action: z.enum(["submission.started", "submission.stored", "analysis.completed", "submission.failed",
    "staticAnalysis.requested", "staticAnalysis.started", "staticAnalysis.completed", "staticAnalysis.failed",
    "secretScan.started", "secretScan.completed", "secretScan.failed",
    "securityAssessment.started", "securityAssessment.completed", "securityAssessment.failed",
    "approval.started", "approval.automatic", "approval.approved", "approval.denied",
    "signing.started", "signing.completed", "signing.failed", "artifact.downloaded"]),
  sequence: z.number().int().min(0).max(40),
  analysis: z.union([analysisAuditSchema, secretAuditSchema, assessmentAuditSchema]).optional(),
  release: releaseAuditSchema.optional(),
}).strict().superRefine((value, context) => {
  if ((value.action.startsWith("staticAnalysis.") && !staticEngineSchema.safeParse(value.analysis?.engine).success)
    || (value.action.startsWith("secretScan.") && value.analysis?.engine !== secretScanEngine)
    || (value.action.startsWith("securityAssessment.") && value.analysis?.engine !== assessmentEngine)) {
    context.addIssue({ code: "custom", message: "Audit-Aktion und Scanner stimmen nicht ueberein." });
  }
  if ((value.action.startsWith("approval.") || value.action.startsWith("signing.") || value.action === "artifact.downloaded") && !value.release) {
    context.addIssue({ code: "custom", message: "Freigabe-/Signaturereignis ohne gebundene Nachweise." });
  }
});

export class PilotInputError extends Error {}
export class PilotSubmissionError extends Error {
  constructor(readonly submissionId: string, cause: unknown) {
    super("Einreichung nicht sicher abgeschlossen. Status und Audit mit dieser GUID pruefen; nicht blind erneut einreichen.", { cause });
  }
}
export class PilotForbiddenError extends Error {}
export class PilotNotFoundError extends Error {}

export function validateCode(filename: string, bytes: Buffer, maxCharacters: number): string {
  if (!isAllowedFileName(filename)) {
    throw new PilotInputError("Erlaubt: einfacher ASCII-Dateiname mit .ps1, .psm1, .psd1, .java, .py oder .js, maximal 204 Zeichen.");
  }
  if (!bytes.length || bytes.length > MAX_FILE_BYTES) throw new PilotInputError(`Datei muss 1 bis ${MAX_FILE_BYTES} Bytes enthalten.`);
  let code;
  try {
    code = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new PilotInputError("Der KI-Pilot akzeptiert ausschliesslich gueltigen UTF-8-Quellcode.");
  }
  if (code.includes("\0")) throw new PilotInputError("Binaere Inhalte sind fuer die KI-Analyse nicht erlaubt.");
  if (!code.trim()) throw new PilotInputError("Die Datei enthaelt keinen analysierbaren Quellcode.");
  if (code.length > maxCharacters) throw new PilotInputError(`KI-Limit: ${maxCharacters} Zeichen; keine automatische Kuerzung.`);
  return code;
}

function jsonBytes(value: unknown): Buffer {
  return Buffer.from(JSON.stringify(value), "utf8");
}

/**
 * Persist originals and reconstruct submission state from independently verified evidence.
 * Blob writes are not a transaction: interrupted work remains inspectable by GUID,
 * and a report or manifest alone must never be projected as a confirmed success.
 */
export class CloudService {
  private readyProbe: Promise<boolean> | undefined;
  private probeAt = 0;
  certificateBindings: CertificateBindingSource | undefined;
  timestampSettings: TimestampSettings | undefined;
  analysisSettings: { deployment(): Promise<string> } | undefined;
  scannerSettings: { versions(): Promise<ScannerVersions | undefined> } | undefined;
  workerEvents: WorkerEventSink | undefined;

  constructor(
    readonly store: ObjectStore,
    readonly analyzer: Analyzer,
    readonly deployment: string,
    readonly maxCodeCharacters: number,
    readonly asyncPowerShellAnalysis = false,
  ) {}

  async isReady(): Promise<boolean> {
    if (!this.readyProbe || Date.now() - this.probeAt > 60000) {
      this.probeAt = Date.now();
      this.readyProbe = (async () => {
        try {
          if (!await this.store.isReady()) return false;
          await this.analyzer.review("readiness.py", "pass\n");
          return true;
        } catch (error) {
          logOperational("web.readinessFailed", {}, error);
          return false;
        }
      })();
    }
    return this.readyProbe;
  }

  private async event(id: string, hash: string, actor: CloudActor, action: z.infer<typeof eventSchema>["action"], filename?: string,
    versions?: ScannerVersions): Promise<void> {
    if (action === "staticAnalysis.requested" && !filename) throw new Error("Analyseanforderung ohne Quelldateiname.");
    const event = eventSchema.parse({
      id: randomUUID(), submissionId: id, sha256: hash, actor, action, occurredAt: new Date().toISOString(),
      sequence: ["submission.started", "submission.stored", "analysis.completed", "submission.failed", "staticAnalysis.requested"].indexOf(action),
      ...(action === "staticAnalysis.requested" && filename ? { analysis: staticAnalysisFor(filename, versions) } : {}),
    });
    await this.store.put("audit", `${id}/${event.occurredAt.replaceAll(":", "-")}-${event.id}.json`, jsonBytes(event));
  }

  async submit(filename: string, bytes: Buffer, actor: CloudActor) {
    validateCode(filename, bytes, this.maxCodeCharacters);
    const id = randomUUID();
    const hash = createHash("sha256").update(bytes).digest("hex");
    const manifest = manifestSchema.parse({
      id, filename, sha256: hash, sizeBytes: bytes.length, submitter: actor, submittedAt: new Date().toISOString(),
    });
    try {
      const storedBytes = await this.persistSubmission(manifest, bytes);
      const code = validateCode(filename, storedBytes, this.maxCodeCharacters);
      const result = await this.analyzer.review(filename, code);
      const report = reportSchema.parse({
        submissionId: id, sha256: hash, model: result.model, deployment: this.deployment,
        promptVersion: "blob-review-v2", analyzedAt: new Date().toISOString(), review: result.review,
        mode: "cloud-pilot", staticScannersRun: false, signingAllowed: false,
      });
      await this.store.put("reports", `${id}.json`, jsonBytes(report));
      await this.event(id, hash, actor, "analysis.completed");
      return { manifest, report, mode: "cloud-pilot", persistent: true, signingAllowed: false };
    } catch (error) {
      return this.failSubmission(id, hash, actor, error);
    }
  }

  /**
   * Capture settings on the immutable manifest, confirm storage, then publish work.
   * STORED acknowledges the original only; analysis and signing finish asynchronously.
   */
  async checkIn(filename: string, bytes: Buffer, actor: CloudActor, details: unknown) {
    if (!actor.roles.includes("Submitter")) throw new PilotForbiddenError("Rolle Submitter erforderlich.");
    const code = validateCode(filename, bytes, MAX_FILE_BYTES);
    const metadata = checkInDetailsSchema.safeParse(details);
    if (!metadata.success) throw new PilotInputError(`Beschreibung (1-${MAX_DESCRIPTION_LENGTH} Zeichen) und einzeilige Abteilung (1-${MAX_DEPARTMENT_LENGTH} Zeichen) erforderlich.`);
    const displayName = actorSchema.shape.displayName.unwrap().safeParse(actor.displayName);
    if (!displayName.success) throw new PilotInputError("Der verifizierte Entra-Anzeigename fehlt. Bitte die Anmeldung pruefen.");
    const certificate = await this.certificateBindings?.resolve(actor);
    const timestampUrl = await this.timestampSettings?.timestampUrl();
    const analysisDeployment = this.asyncPowerShellAnalysis
      ? await this.analysisSettings?.deployment() ?? (this.deployment || undefined) : undefined;
    const scannerVersions = this.asyncPowerShellAnalysis ? await this.scannerSettings?.versions() : undefined;
    const id = randomUUID();
    const hash = createHash("sha256").update(bytes).digest("hex");
    const manifest = manifestSchema.parse({
      id, filename, sha256: hash, sizeBytes: bytes.length, submitter: actor, submittedAt: new Date().toISOString(),
      ...(code.length > this.maxCodeCharacters ? { fullFileAnalysis: true } : {}),
      checkIn: { ...metadata.data, requestorDisplayName: displayName.data, storage: { container: "uploads", blobName: `${id}/original` },
        ...(certificate ? { certificate } : {}), ...(timestampUrl ? { timestampUrl } : {}) },
      ...(this.asyncPowerShellAnalysis ? {
        staticAnalysis: staticAnalysisFor(filename).engine, secretScan: secretScanEngine, securityAssessment: assessmentEngine,
        ...(scannerVersions ? { scannerVersions } : {}),
        ...(analysisDeployment ? { analysisDeployment } : {}),
      } : {}),
    });
    try {
      const publish = manifest.staticAnalysis ? await this.workerEvents?.prepare("analysis", id) : undefined;
      if (manifest.staticAnalysis) {
        await this.event(id, hash, actor, "staticAnalysis.requested", filename, scannerVersions);
        const request = analysisRequestSchema.parse({
          submissionId: id, sha256: hash, actor, requestedAt: manifest.submittedAt,
          ...staticAnalysisFor(filename, scannerVersions),
          secretScan: manifest.secretScan,
          ...(scannerVersions ? { secretScanVersion: scannerVersions.Gitleaks } : {}),
          securityAssessment: manifest.securityAssessment,
        });
        await this.store.put("reports", pendingAnalysisPath(id), jsonBytes(request));
      }
      await this.persistSubmission(manifest, bytes);
      await publish?.();
      if (manifest.staticAnalysis) logOperational("web.analysisQueued", { correlationId: id, stage: "queued" });
      return { manifest, status: "STORED", workflow: checkInWorkflow("complete"), persistent: true, analysisStarted: false, signingAllowed: false,
        ...(manifest.staticAnalysis ? { staticAnalysis: { state: "PENDING" }, secretScan: { state: "PENDING" },
          securityAssessment: { state: "PENDING" } } : {}) };
    } catch (error) {
      return this.failSubmission(id, hash, actor, error);
    }
  }

  private async persistSubmission(manifest: SubmissionManifest, bytes: Buffer): Promise<Buffer> {
    const { id, sha256: hash, submitter: actor } = manifest;
    const started = performance.now();
    logOperational("web.submissionStarted", { correlationId: id, stage: "submission" });
    await this.event(id, hash, actor, "submission.started");
    await this.store.put("uploads", `${id}/original`, bytes);
    await this.store.put("manifests", `${id}.json`, jsonBytes(manifest));
    const storedBytes = await this.store.get("uploads", `${id}/original`);
    if (storedBytes.length !== manifest.sizeBytes || createHash("sha256").update(storedBytes).digest("hex") !== hash) {
      throw new Error("Blob-Snapshot stimmt nicht mit dem Originalhash ueberein.");
    }
    await this.event(id, hash, actor, "submission.stored");
    logOperational("web.submissionStored", { correlationId: id, stage: "submission", durationMs: Math.round(performance.now() - started) });
    return storedBytes;
  }

  private async failSubmission(id: string, hash: string, actor: CloudActor, error: unknown): Promise<never> {
    logOperational("web.submissionFailed", { correlationId: id }, error);
    try {
      await this.event(id, hash, actor, "submission.failed");
    } catch (auditError) {
      logOperational("web.auditFailed", { correlationId: id }, auditError);
    }
    throw new PilotSubmissionError(id, error);
  }

  async listOwnCheckIns(actor: CloudActor, continuationToken?: string) {
    if (!actor.roles.includes("Submitter")) throw new PilotForbiddenError("Rolle Submitter erforderlich.");
    const page = await this.store.listPage("manifests", "", 50, continuationToken);
    const items: CheckInListItem[] = [];
    for (let offset = 0; offset < page.paths.length; offset += 5) {
      const manifests = await Promise.all(page.paths.slice(offset, offset + 5).map(async path => {
        const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", path)).toString("utf8")));
        if (path !== `${manifest.id}.json`) throw new Error("Manifest-GUID stimmt nicht mit dem Blob-Pfad ueberein.");
        return manifest;
      }));
      for (const manifest of manifests) {
        if (manifest.submitter.tenantId.toLowerCase() !== actor.tenantId.toLowerCase()
          || manifest.submitter.objectId.toLowerCase() !== actor.objectId.toLowerCase()) continue;
        items.push({
          id: manifest.id, filename: manifest.filename, submittedAt: manifest.submittedAt,
          description: manifest.checkIn?.description ?? "", department: manifest.checkIn?.department ?? "",
        });
      }
    }
    return { items, continuationToken: page.continuationToken };
  }

  async getSubmission(id: string, actor: CloudActor) {
    let manifestBytes: Buffer;
    try {
      manifestBytes = await this.store.get("manifests", `${id}.json`);
    } catch (error) {
      if (isMissingBlob(error)) {
        const events = await this.listAudit(id);
        if (!events.length) throw new PilotNotFoundError("Keine Einreichungsnachweise unter dieser GUID gefunden.");
        const owner = events[0]?.actor;
        if (!actor.roles.some(role => role === "Audit.Reader" || role === "Approver")
          && (!owner || owner.objectId !== actor.objectId || owner.tenantId !== actor.tenantId)) {
          throw new PilotForbiddenError("Kein Zugriff auf diese Einreichung.");
        }
        return { submissionId: id, status: "UNCERTAIN", message: "Manifest fehlt; Audit zur GUID pruefen.", signingAllowed: false };
      }
      throw error;
    }
    const manifest = manifestSchema.parse(JSON.parse(manifestBytes.toString("utf8")));
    if (manifest.id !== id) throw new Error("Manifest-GUID stimmt nicht mit dem Blob-Pfad ueberein.");
    if (!actor.roles.some(role => role === "Audit.Reader" || role === "Approver")
      && (manifest.submitter.objectId !== actor.objectId || manifest.submitter.tenantId !== actor.tenantId)) {
      throw new PilotForbiddenError("Kein Zugriff auf diese Einreichung.");
    }
    const events = await this.listAudit(id);
    if (manifest.checkIn) {
      if (manifest.checkIn.storage.blobName !== `${id}/original`
        || manifest.checkIn.requestorDisplayName !== manifest.submitter.displayName
        || events.some(event => event.sha256 !== manifest.sha256)) {
        throw new Error("Check-in-Nachweise stimmen nicht mit dem Manifest ueberein.");
      }
      let complete = events.some(event => event.action === "submission.stored") && !events.some(event => event.action === "submission.failed");
      try {
        const bytes = await this.store.get("uploads", manifest.checkIn.storage.blobName);
        complete = complete && bytes.length === manifest.sizeBytes && createHash("sha256").update(bytes).digest("hex") === manifest.sha256;
      } catch (error) {
        if (!isMissingBlob(error)) throw error;
        complete = false;
      }
      const staticAnalysis = manifest.staticAnalysis ? await this.readStaticAnalysis(manifest, events, complete) : undefined;
      const secretScan = manifest.secretScan ? await this.readSecretScan(manifest, events, complete) : undefined;
      const securityAssessment = manifest.securityAssessment
        ? await this.readScannerReport(manifest, events, complete, "securityAssessment") : undefined;
      const securityRating = rateSecurity(staticAnalysis, secretScan, securityAssessment);
      const states = [staticAnalysis?.state, secretScan?.state].filter(state => state !== undefined);
      const staticState = states.includes("UNCERTAIN") ? "UNCERTAIN" : states.includes("RUNNING") ? "RUNNING"
        : states.includes("PENDING") ? (staticAnalysis?.state === "COMPLETED" || staticAnalysis?.state === "FAILED" ? "RUNNING" : "PENDING")
          : states.includes("FAILED") ? "FAILED" : states.length ? "COMPLETED" : undefined;
      return { manifest, status: complete ? "STORED" : "UNCERTAIN",
        workflow: { ...checkInWorkflow(complete ? "complete" : "uncertain",
          staticState === "COMPLETED" ? "complete" : staticState === "FAILED" ? "error"
            : staticState === "RUNNING" ? "active" : staticState === "UNCERTAIN" ? "uncertain" : "pending",
          securityAssessment?.state === "COMPLETED" ? "complete" : securityAssessment?.state === "FAILED" ? "error"
            : securityAssessment?.state === "RUNNING" ? "active" : securityAssessment?.state === "UNCERTAIN" ? "uncertain" : "pending"),
          securityRating: securityRating.state === "COMPLETED" ? "complete" : securityRating.state === "FAILED" ? "error"
            : securityRating.state === "UNCERTAIN" ? "uncertain" : securityRating.state === "RUNNING" ? "active" : "pending" },
        securityRating,
        analysisStarted: events.some(event => event.action === "staticAnalysis.started"), signingAllowed: false,
        ...(staticAnalysis ? { staticAnalysis } : {}), ...(secretScan ? { secretScan } : {}),
        ...(securityAssessment ? { securityAssessment } : {}) };
    }
    if (!events.some(event => event.action === "analysis.completed") || events.some(event => event.action === "submission.failed")) {
      return { manifest, status: "UNCERTAIN", signingAllowed: false };
    }
    const report = reportSchema.parse(JSON.parse((await this.store.get("reports", `${id}.json`)).toString("utf8")));
    if (report.submissionId !== id || report.sha256 !== manifest.sha256
      || events.some(event => event.sha256 !== manifest.sha256)) {
      throw new Error("Evidence stimmt nicht mit dem Manifest ueberein.");
    }
    return { manifest, report, status: "ANALYZED", signingAllowed: false };
  }

  async listAudit(id: string) {
    const paths = await this.store.list("audit", `${id}/`, 101);
    if (paths.length > 100) throw new Error("Audit-Limit erreicht; keine stille Kuerzung.");
    const events = [];
    for (const path of paths) {
      const event = eventSchema.parse(JSON.parse((await this.store.get("audit", path)).toString("utf8")));
      if (event.submissionId !== id) throw new Error("Audit-GUID stimmt nicht mit dem Blob-Pfad ueberein.");
      events.push(event);
    }
    return events.sort((left, right) => left.sequence - right.sequence || left.occurredAt.localeCompare(right.occurredAt));
  }

  private async readSecretScan(manifest: SubmissionManifest, events: z.infer<typeof eventSchema>[], sourceComplete: boolean) {
    return this.readScannerReport(manifest, events, sourceComplete, "secretScan");
  }

  private async readStaticAnalysis(manifest: SubmissionManifest, events: z.infer<typeof eventSchema>[], sourceComplete: boolean) {
    return this.readScannerReport(manifest, events, sourceComplete, "staticAnalysis");
  }

  private async readScannerReport(manifest: SubmissionManifest, events: z.infer<typeof eventSchema>[], sourceComplete: boolean,
    stage: "staticAnalysis" | "secretScan" | "securityAssessment") {
    const path = stage === "securityAssessment" ? assessmentReportPath(manifest.id)
      : stage === "staticAnalysis" ? staticReportPath(manifest.id, manifest.staticAnalysis) : secretReportPath(manifest.id);
    let bytes: Buffer;
    try { bytes = await this.store.get("reports", path); }
    catch (error) {
      if (!isMissingBlob(error)) throw error;
      const state: StaticAnalysisState = !sourceComplete ? "UNCERTAIN"
        : events.some(event => event.action === `${stage}.started`) ? "RUNNING" : "PENDING";
      return { state };
    }
    const report = stage === "staticAnalysis" ? staticReportSchema.parse(JSON.parse(bytes.toString("utf8")))
      : stage === "secretScan" ? secretReportSchema.parse(JSON.parse(bytes.toString("utf8")))
        : assessmentReportSchema.parse(JSON.parse(bytes.toString("utf8")));
    if (report.submissionId !== manifest.id || report.sha256 !== manifest.sha256
      || (stage === "staticAnalysis" && report.engine !== manifest.staticAnalysis)
      || (report.engine !== assessmentEngine
        && report.engineVersion !== (manifest.scannerVersions ?? baselineScannerVersions)[report.engine])
      || (report.engine === assessmentEngine && manifest.analysisDeployment && report.deployment !== manifest.analysisDeployment)) {
      throw new Error("Analysebericht passt nicht zum Original oder zum gebundenen Modelldeployment.");
    }
    const action = report.status === "COMPLETED" ? `${stage}.completed` : `${stage}.failed`;
    const confirmed = events.some(event => event.action === action
      && event.analysis?.reportBlobName === path
      && event.analysis.engine === report.engine && event.analysis.engineVersion === report.engineVersion
      && event.analysis.reportSha256 === createHash("sha256").update(bytes).digest("hex")
      && event.analysis.workerPrincipalId === report.workerPrincipalId);
    let inputsConfirmed = true;
    if (report.engine === assessmentEngine && report.inputs) {
      for (const [scanner, reference] of Object.entries(report.inputs)) {
        const expected = scanner === "Gitleaks" ? secretReportPath(manifest.id) : staticReportPath(manifest.id, manifest.staticAnalysis);
        if (scanner !== "Gitleaks" && scanner !== manifest.staticAnalysis) { inputsConfirmed = false; break; }
        if (reference.reportBlobName !== expected) { inputsConfirmed = false; break; }
        try {
          const input = await this.store.get("reports", expected);
          const stage = scanner === "Gitleaks" ? "secretScan" : "staticAnalysis";
          inputsConfirmed = inputsConfirmed && reference.reportSha256 === createHash("sha256").update(input).digest("hex")
            && events.some(event => (event.action === `${stage}.completed` || event.action === `${stage}.failed`)
              && event.analysis?.reportBlobName === expected && event.analysis.reportSha256 === reference.reportSha256);
        } catch (error) {
          if (!isMissingBlob(error)) throw error;
          inputsConfirmed = false;
        }
      }
    }
    const state: StaticAnalysisState = sourceComplete && confirmed && inputsConfirmed ? report.status : "UNCERTAIN";
    return { state, report };
  }
}
