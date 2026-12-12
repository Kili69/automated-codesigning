import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { CloudService, eventSchema, manifestSchema, validateCode } from "../cloud/service.js";
import { isMissingBlob, type AnalysisStore } from "../cloud/store.js";
import { analysisEngine, analysisRequestSchema, pendingAnalysisPath, pendingAnalysisPrefix,
  staticReportPath, staticReportSchema, staticAnalysisFor, type AnalyzerResult } from "../cloud/static-analysis.js";
import type { AnalysisQueue, AnalysisMessage } from "./queue.js";
import type { StaticAnalyzer } from "./powershell.js";
import type { SecretScanner } from "./gitleaks.js";
import { secretScanEngine, GITLEAKS_VERSION, secretReportPath, secretReportSchema } from "../cloud/secret-scan.js";
import { assessmentEngine, assessmentDisclaimer, ASSESSMENT_PROMPT_VERSION, assessmentReportPath, assessmentReportSchema } from "../cloud/security-assessment.js";
import { prepareAssessmentInput, validateAssessment, type SecurityAssessor } from "./assessment.js";
import { FoundryError } from "../cloud/foundry-client.js";
import { MAX_FILE_BYTES } from "../models.js";
import { baselineScannerVersions } from "../scanner-models.js";
import { logOperational } from "../operations.js";
import type { WorkerEvents } from "../workers/events.js";

type Request = z.infer<typeof analysisRequestSchema>;
type Report = z.infer<typeof staticReportSchema>;
type SecretReport = z.infer<typeof secretReportSchema>;
type AssessmentReport = z.infer<typeof assessmentReportSchema>;
type ScannerAction = "staticAnalysis.started" | "staticAnalysis.completed" | "staticAnalysis.failed"
  | "secretScan.started" | "secretScan.completed" | "secretScan.failed"
  | "securityAssessment.started" | "securityAssessment.completed" | "securityAssessment.failed";
class SourcePendingError extends Error {}
const bytes = (value: unknown) => Buffer.from(JSON.stringify(value), "utf8");
const hash = (value: Buffer) => createHash("sha256").update(value).digest("hex");

/**
 * Consume at-least-once work by validating immutable source/report/audit bindings.
 * Existing reports are reused, not overwritten, so a retry can finish an interrupted
 * audit without rerunning tools or changing the result that a later decision hashes.
 */
export class AnalysisWorker {
  constructor(
    private readonly store: AnalysisStore,
    private readonly queue: AnalysisQueue,
    private readonly analyzer: StaticAnalyzer,
    private readonly principalId: string,
    private readonly now: () => number = Date.now,
    private readonly secretScanner?: SecretScanner,
    private readonly assessor?: SecurityAssessor,
    private readonly sourceAnalyzer?: { analyze(bytes: Buffer, signal: AbortSignal, filename: string, version?: string): Promise<AnalyzerResult> },
    private readonly events?: WorkerEvents,
  ) { z.uuid().parse(principalId); }

  async run(): Promise<void> {
    const pending = this.events ? [] : await this.store.list("reports", pendingAnalysisPrefix, 20);
    for (const path of pending) {
      const id = z.uuid().parse(path.slice(pendingAnalysisPrefix.length, -5));
      if (path !== pendingAnalysisPath(id)) throw new Error("Ungueltiger Analyseauftragspfad.");
      await this.queue.send(id);
    }
    const deadline = this.now() + 240000;
    for (let count = 0; count < 10 && this.now() < deadline; count++) {
      const message = await this.queue.receive();
      if (!message) return;
      try { await this.process(message); }
      catch (error) {
        const correlation = z.uuid().safeParse(message.text);
        const context = { ...(correlation.success ? { correlationId: correlation.data } : {}), attempt: message.attempts };
        if (message.attempts >= 5) {
          const id = z.uuid().safeParse(message.text);
          if (this.events && id.success) {
            const event = { kind: "analysis" as const, id: id.data };
            await this.events.repository.quarantine(event);
            await this.events.repository.remove(event);
          }
          await this.queue.quarantine(message, error instanceof Error ? error.message : "Unbekannter Queue-Fehler.");
          logOperational("analysis.quarantined", context, error);
        } else {
          await this.queue.defer(message);
          logOperational("analysis.retry", context, error);
        }
      }
    }
  }

  private async audit(request: Request, action: ScannerAction, report?: Buffer) {
    const secret = action.startsWith("secretScan.");
    const ai = action.startsWith("securityAssessment.");
    const engine = ai ? assessmentEngine : secret ? secretScanEngine : request.engine;
    const reportBlobName = ai ? assessmentReportPath(request.submissionId)
      : secret ? secretReportPath(request.submissionId) : staticReportPath(request.submissionId, request.engine);
    const details = report ? (ai ? assessmentReportSchema.parse(JSON.parse(report.toString()))
      : secret ? secretReportSchema.parse(JSON.parse(report.toString())) : staticReportSchema.parse(JSON.parse(report.toString()))) : undefined;
    const version = details?.engineVersion ?? (ai ? ASSESSMENT_PROMPT_VERSION : secret ? request.secretScanVersion ?? GITLEAKS_VERSION : request.engineVersion);
    const result = details?.engine === assessmentEngine ? details.assessment : details?.result;
    const baseSequence = ai ? 11 : secret ? 8 : 5;
    const event = eventSchema.parse({
      id: randomUUID(), submissionId: request.submissionId, sha256: request.sha256,
      actor: request.actor, occurredAt: new Date(this.now()).toISOString(), action,
      sequence: baseSequence + (action.endsWith(".started") ? 0 : action.endsWith(".completed") ? 1 : 2),
      analysis: { engine, engineVersion: version, workerPrincipalId: this.principalId,
        ...(report ? { reportBlobName, reportSha256: hash(report),
          ...(result ? { findingCount: result.findings.length } : {}),
          ...(details?.engine === assessmentEngine && details.assessment ? { risk: details.assessment.risk } : {}),
          ...(details?.error ? { error: details.error } : {}) } : {}) },
    });
    const path = `${request.submissionId}/${ai ? "security-assessment" : secret ? "gitleaks" : request.engine.toLowerCase()}/${action}.json`;
    await this.store.putIfAbsent("audit", path, bytes(event));
    const saved = eventSchema.parse(JSON.parse((await this.store.get("audit", path)).toString()));
    if (saved.submissionId !== request.submissionId || saved.sha256 !== request.sha256 || saved.action !== action
      || saved.analysis?.workerPrincipalId !== this.principalId
      || saved.analysis.engine !== engine || saved.analysis.engineVersion !== version
      || (report && saved.analysis.reportSha256 !== hash(report))) throw new Error("Analyse-Audit stimmt nicht mit dem Auftrag ueberein.");
    if (!action.endsWith(".failed")) logOperational(action.endsWith(".started") ? "analysis.scanStarted" : "analysis.scanCompleted", {
      correlationId: request.submissionId, stage: ai ? "securityAssessment" : secret ? "secretScan" : "staticAnalysis",
      ...(!ai ? { scanner: secret ? "Gitleaks" : request.engine, version } : {}),
      ...(details ? { durationMs: Math.max(0, Date.parse(details.finishedAt) - Date.parse(details.startedAt)) } : {}),
      ...(result ? { findingCount: result.findings.length } : {}),
    });
  }

  private async finish(request: Request, report: Report | SecretReport | AssessmentReport) {
    const secret = report.engine === secretScanEngine;
    const ai = report.engine === assessmentEngine;
    const path = ai ? assessmentReportPath(request.submissionId) : secret ? secretReportPath(request.submissionId) : staticReportPath(request.submissionId, request.engine);
    await this.store.putIfAbsent("reports", path, bytes(report));
    const savedBytes = await this.store.get("reports", path);
    const saved = ai ? assessmentReportSchema.parse(JSON.parse(savedBytes.toString())) : secret ? secretReportSchema.parse(JSON.parse(savedBytes.toString()))
      : staticReportSchema.parse(JSON.parse(savedBytes.toString()));
    if (saved.submissionId !== request.submissionId || saved.sha256 !== request.sha256 || saved.engine !== report.engine
      || (!ai && !secret && (saved.engine !== request.engine || saved.engineVersion !== request.engineVersion))
      || (secret && saved.engineVersion !== (request.secretScanVersion ?? GITLEAKS_VERSION))
      || saved.workerPrincipalId !== this.principalId) throw new Error("Analysebericht stimmt nicht mit dem Auftrag ueberein.");
    await this.audit(request, saved.status === "COMPLETED" ? (ai ? "securityAssessment.completed" : secret ? "secretScan.completed" : "staticAnalysis.completed")
      : (ai ? "securityAssessment.failed" : secret ? "secretScan.failed" : "staticAnalysis.failed"), savedBytes);
  }

  private async readOriginal(request: Request): Promise<Buffer> {
    const id = request.submissionId;
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${id}.json`)).toString()));
    if (manifest.id !== id || manifest.sha256 !== request.sha256 || manifest.staticAnalysis !== request.engine
      || manifest.secretScan !== request.secretScan
      || manifest.securityAssessment !== request.securityAssessment
      || manifest.submitter.objectId !== request.actor.objectId || manifest.submitter.tenantId !== request.actor.tenantId
      || request.engineVersion !== (manifest.scannerVersions ?? baselineScannerVersions)[request.engine]
      || (request.secretScanVersion ?? GITLEAKS_VERSION) !== (manifest.scannerVersions ?? baselineScannerVersions).Gitleaks
      || staticAnalysisFor(manifest.filename).engine !== request.engine) throw new Error("Original und Analyseauftrag passen nicht zusammen.");
    const service = new CloudService(this.store, { async review() { throw new Error("KI-Analyse ist hier nicht erlaubt."); } }, "", 24000);
    const events = await service.listAudit(id);
    if (events.some(event => event.sha256 !== request.sha256 || event.action === "submission.failed")) throw new Error("Upload wurde nicht sicher abgeschlossen.");
    if (!events.some(event => event.action === "submission.stored")) throw new SourcePendingError("Upload noch nicht bestaetigt.");
    const original = await this.store.get("uploads", `${id}/original`);
    if (original.length !== manifest.sizeBytes || hash(original) !== request.sha256) throw new Error("Originalhash oder Dateigroesse weicht ab.");
    validateCode(manifest.filename, original, MAX_FILE_BYTES);
    return original;
  }

  private async runAssessment(request: Request, signal: AbortSignal, confirmLease: () => Promise<void>): Promise<void> {
    if (!this.assessor || !request.secretScan) throw new Error("Foundry-Sicherheitsbewertung ist fuer diesen Auftrag nicht konfiguriert.");
    const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${request.submissionId}.json`)).toString()));
    const deployment = manifest.analysisDeployment ?? this.assessor.deployment;
    const pssaBytes = await this.store.get("reports", staticReportPath(request.submissionId, request.engine));
    const secretsBytes = await this.store.get("reports", secretReportPath(request.submissionId));
    const pssa = staticReportSchema.parse(JSON.parse(pssaBytes.toString()));
    const secrets = secretReportSchema.parse(JSON.parse(secretsBytes.toString()));
    const staticReference = { reportBlobName: staticReportPath(request.submissionId, request.engine), reportSha256: hash(pssaBytes) };
    const secretReference = { reportBlobName: secretReportPath(request.submissionId), reportSha256: hash(secretsBytes) };
    const inputs = request.engine === analysisEngine
      ? { PSScriptAnalyzer: staticReference, Gitleaks: secretReference }
      : { Semgrep: staticReference, Gitleaks: secretReference };
    const missingScanners = [
      ...(pssa.status === "FAILED" ? [request.engine] : []),
      ...(secrets.status === "FAILED" ? ["Gitleaks" as const] : []),
    ];
    const service = new CloudService(this.store, { async review() { throw new Error("Legacy-KI nicht erlaubt."); } }, "", 24000);
    const events = await service.listAudit(request.submissionId);
    for (const [stage, report, reference] of [
      ["staticAnalysis", pssa, staticReference], ["secretScan", secrets, secretReference],
    ] as const) {
      if (report.submissionId !== request.submissionId || report.sha256 !== request.sha256
        || !events.some(event => event.action === `${stage}.${report.status === "COMPLETED" ? "completed" : "failed"}`
          && event.analysis?.reportBlobName === reference.reportBlobName
          && event.analysis.reportSha256 === reference.reportSha256 && event.analysis.workerPrincipalId === report.workerPrincipalId
          && event.analysis.engine === report.engine && event.analysis.engineVersion === report.engineVersion)) {
        throw new Error("KI-Eingaben haben keinen passenden Scanner-Abschlussnachweis.");
      }
    }
    let existing: AssessmentReport | undefined;
    try { existing = assessmentReportSchema.parse(JSON.parse((await this.store.get("reports", assessmentReportPath(request.submissionId))).toString())); }
    catch (error) { if (!isMissingBlob(error)) throw error; }
    if (existing) {
      if (manifest.analysisDeployment && existing.deployment !== manifest.analysisDeployment) {
        throw new Error("KI-Bericht passt nicht zum gebundenen Modelldeployment.");
      }
      if (existing.inputs && JSON.stringify(existing.inputs) !== JSON.stringify(inputs)) throw new Error("KI-Bericht passt nicht zu den Scanner-Eingaben.");
      await confirmLease();
      await this.finish(request, existing);
      return;
    }
    const startedAt = new Date(this.now()).toISOString();
    const common = {
      submissionId: request.submissionId, sha256: request.sha256, engine: assessmentEngine, engineVersion: ASSESSMENT_PROMPT_VERSION,
      startedAt, workerPrincipalId: this.principalId, deployment, inputs, missingScanners,
      signingAllowed: false,
      disclaimer: assessmentDisclaimer,
    };
    let report: AssessmentReport;
    try {
      const original = await this.readOriginal(request);
      await confirmLease();
      await this.audit(request, "securityAssessment.started");
      const input = { filename: manifest.filename, code: validateCode(manifest.filename, original, MAX_FILE_BYTES), deployment, pssa, secrets };
      const result = await this.assessor.assess(input, signal);
      const prepared = prepareAssessmentInput(input);
      validateAssessment(result.assessment, prepared);
      if (manifest.fullFileAnalysis && !result.coverage) throw new Error("Vollstaendige KI-Abschnittsabdeckung fehlt.");
      if (result.coverage && result.coverage.sourceCharacters !== prepared.data.sourceCode.length) {
        throw new Error("KI-Abschnittsabdeckung stimmt nicht mit dem Original ueberein.");
      }
      report = assessmentReportSchema.parse({ ...common, finishedAt: new Date(this.now()).toISOString(),
        status: "COMPLETED", model: result.model, assessment: result.assessment,
        ...(result.modelAttempts ? { modelAttempts: result.modelAttempts } : {}),
        ...(result.coverage ? { coverage: result.coverage } : {}),
        ...(result.correctedValidationFailure ? { correctedValidationFailure: result.correctedValidationFailure } : {}) });
    } catch (error) {
      await confirmLease();
      if ((error instanceof SourcePendingError || isMissingBlob(error)) && this.now() - Date.parse(request.requestedAt) < 3600000) throw error;
      logOperational("analysis.scanFailed", { correlationId: request.submissionId, stage: "securityAssessment",
        durationMs: Math.max(0, this.now() - Date.parse(startedAt)) }, error);
      report = assessmentReportSchema.parse({ ...common, finishedAt: new Date(this.now()).toISOString(), status: "FAILED",
        ...(error instanceof FoundryError && error.modelAttempts ? { modelAttempts: error.modelAttempts } : {}),
        error: error instanceof FoundryError ? `${error.message} Keine Risikofreigabe.`
          : "KI-Sicherheitsbewertung nicht moeglich: Eingaben, Foundry-Aufruf oder Ergebnis ungueltig. Keine Risikofreigabe." });
    }
    await confirmLease();
    await this.finish(request, report);
  }

  private async runSecretScan(request: Request, signal: AbortSignal, confirmLease: () => Promise<void>): Promise<void> {
    if (!this.secretScanner) throw new Error("Gitleaks ist fuer diesen Analyseauftrag nicht konfiguriert.");
    let existing: SecretReport | undefined;
    try { existing = secretReportSchema.parse(JSON.parse((await this.store.get("reports", secretReportPath(request.submissionId))).toString())); }
    catch (error) { if (!isMissingBlob(error)) throw error; }
    if (existing) {
      await confirmLease();
      await this.finish(request, existing);
      return;
    }
    const startedAt = new Date(this.now()).toISOString();
    let report: SecretReport;
    try {
      const original = await this.readOriginal(request);
      await confirmLease();
      await this.audit(request, "secretScan.started");
      const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${request.submissionId}.json`)).toString()));
      const result = await this.secretScanner.analyze(original, signal, manifest.filename, request.secretScanVersion ?? GITLEAKS_VERSION);
      report = secretReportSchema.parse({
        submissionId: request.submissionId, sha256: request.sha256, engine: secretScanEngine,
        engineVersion: request.secretScanVersion ?? GITLEAKS_VERSION, startedAt, finishedAt: new Date(this.now()).toISOString(),
        workerPrincipalId: this.principalId, status: "COMPLETED", result, signingAllowed: false,
      });
    } catch (error) {
      await confirmLease();
      if ((error instanceof SourcePendingError || isMissingBlob(error)) && this.now() - Date.parse(request.requestedAt) < 3600000) throw error;
      logOperational("analysis.scanFailed", { correlationId: request.submissionId, stage: "secretScan", scanner: "Gitleaks",
        version: request.secretScanVersion ?? GITLEAKS_VERSION, durationMs: Math.max(0, this.now() - Date.parse(startedAt)) }, error);
      report = secretReportSchema.parse({
        submissionId: request.submissionId, sha256: request.sha256, engine: secretScanEngine,
        engineVersion: request.secretScanVersion ?? GITLEAKS_VERSION, startedAt, finishedAt: new Date(this.now()).toISOString(),
        workerPrincipalId: this.principalId, status: "FAILED",
        error: error instanceof Error ? (error.message || error.name).slice(0, 2000) : "Unbekannter Secret-Scan-Fehler.",
        signingAllowed: false,
      });
    }
    await confirmLease();
    await this.finish(request, report);
  }

  async process(message: AnalysisMessage): Promise<void> {
    const id = z.uuid().parse(message.text);
    const path = pendingAnalysisPath(id);
    let request: Request;
    try { request = analysisRequestSchema.parse(JSON.parse((await this.store.get("reports", path)).toString())); }
    catch (error) {
      if (!isMissingBlob(error)) throw error;
      const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${id}.json`)).toString()));
      const report = staticReportSchema.parse(JSON.parse((await this.store.get("reports", staticReportPath(id, manifest.staticAnalysis))).toString()));
      if (report.submissionId !== id || report.sha256 !== manifest.sha256 || report.engine !== manifest.staticAnalysis
        || report.engineVersion !== (manifest.scannerVersions ?? baselineScannerVersions)[report.engine]) throw new Error("Ungueltige abgeschlossene Analyse.");
      if (manifest.secretScan) {
        const secret = secretReportSchema.parse(JSON.parse((await this.store.get("reports", secretReportPath(id))).toString()));
        if (secret.submissionId !== id || secret.sha256 !== manifest.sha256
          || secret.engineVersion !== (manifest.scannerVersions ?? baselineScannerVersions).Gitleaks) throw new Error("Ungueltiger abgeschlossener Secret-Scan.");
      }
      if (manifest.securityAssessment) {
        const assessment = assessmentReportSchema.parse(JSON.parse((await this.store.get("reports", assessmentReportPath(id))).toString()));
        if (assessment.submissionId !== id || assessment.sha256 !== manifest.sha256
          || (manifest.analysisDeployment && assessment.deployment !== manifest.analysisDeployment)) {
          throw new Error("Ungueltige abgeschlossene KI-Bewertung.");
        }
      }
      if (this.events) {
        await (await this.events.prepare("signing-analysis", id))();
        await this.events.repository.remove({ kind: "analysis", id });
      }
      await this.queue.complete(message);
      return;
    }
    if (request.submissionId !== id) throw new Error("Analyseauftrag und Queue-GUID weichen ab.");
    const lease = await this.store.tryLease("reports", path);
    if (!lease) { await this.queue.defer(message); return; }
    const controller = new AbortController();
    let renewal: Promise<void> | undefined;
    let leaseError: unknown;
    let removed = false;
    const timer = setInterval(() => {
      if (renewal) return;
      renewal = lease.renew().catch(error => {
        leaseError = error;
        controller.abort();
      }).finally(() => { renewal = undefined; });
    }, 15000);
    const ensureLease = () => { if (leaseError) throw new Error("Analyse-Lease verloren.", { cause: leaseError }); };
    const confirmLease = async () => {
      if (renewal) await renewal;
      ensureLease();
      await lease.renew();
      ensureLease();
    };
    try {
      let existing: Report | undefined;
      try { existing = staticReportSchema.parse(JSON.parse((await this.store.get("reports", staticReportPath(id, request.engine))).toString())); }
      catch (error) { if (!isMissingBlob(error)) throw error; }
      if (existing) {
        await confirmLease();
        await this.finish(request, existing);
      } else {
        const startedAt = new Date(this.now()).toISOString();
        let report: Report;
        try {
          const original = await this.readOriginal(request);
          await confirmLease();
          await this.audit(request, "staticAnalysis.started");
          const manifest = manifestSchema.parse(JSON.parse((await this.store.get("manifests", `${id}.json`)).toString()));
          let result: AnalyzerResult;
          if (request.engine === analysisEngine) result = await this.analyzer.analyze(original, controller.signal, request.engineVersion, manifest.filename);
          else if (this.sourceAnalyzer) result = await this.sourceAnalyzer.analyze(original, controller.signal, manifest.filename, request.engineVersion);
          else throw new Error("Semgrep ist fuer diesen Auftrag nicht konfiguriert.");
          ensureLease();
          report = staticReportSchema.parse({
            submissionId: id, sha256: request.sha256, engine: request.engine, engineVersion: request.engineVersion,
            startedAt, finishedAt: new Date(this.now()).toISOString(), workerPrincipalId: this.principalId,
            status: "COMPLETED", result, signingAllowed: false,
          });
        } catch (error) {
          ensureLease();
          if ((error instanceof SourcePendingError || isMissingBlob(error)) && this.now() - Date.parse(request.requestedAt) < 3600000) throw error;
          logOperational("analysis.scanFailed", { correlationId: id, stage: "staticAnalysis", scanner: request.engine, version: request.engineVersion,
            durationMs: Math.max(0, this.now() - Date.parse(startedAt)) }, error);
          report = staticReportSchema.parse({
            submissionId: id, sha256: request.sha256, engine: request.engine, engineVersion: request.engineVersion,
            startedAt, finishedAt: new Date(this.now()).toISOString(), workerPrincipalId: this.principalId,
            status: "FAILED", error: error instanceof Error ? error.message.slice(0, 2000) : "Unbekannter Analysefehler.",
            signingAllowed: false,
          });
        }
        await confirmLease();
        await this.finish(request, report);
      }
      if (request.secretScan) await this.runSecretScan(request, controller.signal, confirmLease);
      if (request.securityAssessment) await this.runAssessment(request, controller.signal, confirmLease);
      // Persist the successor before removing this leased request. Queue publication
      // and acknowledgement can fail independently without losing the downstream work.
      const publish = await this.events?.prepare("signing-analysis", id);
      ensureLease();
      if (renewal) await renewal;
      ensureLease();
      clearInterval(timer);
      await lease.remove();
      removed = true;
      await publish?.();
      await this.events?.repository.remove({ kind: "analysis", id });
      await this.queue.complete(message);
    } finally {
      clearInterval(timer);
      if (renewal) await renewal;
      if (!removed) await lease.release();
    }
  }
}
