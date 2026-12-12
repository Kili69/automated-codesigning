import assert from "node:assert/strict";
import { createHash, randomUUID, sign } from "node:crypto";
import { test } from "node:test";
import { RestError } from "@azure/storage-blob";
import { CloudService } from "../src/cloud/service.js";
import type { CloudActor } from "../src/cloud/auth.js";
import type { AnalysisStore, Container } from "../src/cloud/store.js";
import { AnalysisWorker } from "../src/analysis/worker.js";
import { encodePoisonMessage, type AnalysisQueue, type AnalysisMessage } from "../src/analysis/queue.js";
import { PSSA_VERSION, SEMGREP_VERSION, pendingAnalysisPath, staticReportPath, type AnalyzerResult } from "../src/cloud/static-analysis.js";
import { parseSemgrepReport } from "../src/analysis/semgrep.js";
import { verifyDetachedSignature } from "../src/signing/detached.js";
import { signingCertificateFixture } from "./support/signing-certificate.js";
import { GITLEAKS_VERSION, secretReportPath, type SecretScanResult } from "../src/cloud/secret-scan.js";
import { parseGitleaksReport } from "../src/analysis/gitleaks.js";
import { ASSESSMENT_PROMPT_VERSION, assessmentReportPath, assessmentReportSchema, type SecurityAssessment } from "../src/cloud/security-assessment.js";
import { AssessmentValidationError, FoundrySecurityAssessor, type AssessmentInput } from "../src/analysis/assessment.js";
import { MAX_FILE_BYTES } from "../src/models.js";
import { once } from "node:events";
import { createApp } from "../src/app.js";
import { readCloudConfig } from "../src/cloud/config.js";
import { auditAnalysisView } from "../src/browser/audit-results.js";
import { approvalAuditView } from "../src/browser/approval-audit.js";
import { ReleaseService, ReleaseConflictError, SigningCertificateError, decisionSchema, digest, type ScriptSigner } from "../src/cloud/releases.js";
import { CertificateBindingError } from "../src/cloud/certificate-binding.js";
import { vaultCertificateName } from "../src/cloud/certificate-names.js";
import type { CertificateBinding } from "../src/admin-models.js";
import type { TimestampOutcome } from "../src/release-models.js";
import { securityRiskLevels, securityRiskSchema, legacySecurityRiskLevels, automaticSigningModes, type AutomaticSigningMode } from "../src/risk-levels.js";
import { probeSigning } from "../src/signing/probe.js";
import { FoundryError } from "../src/cloud/foundry-client.js";
import { RATING_POLICY_VERSION } from "../src/cloud/security-rating.js";
import { PolicyUnavailableError, type AccessPolicyReader, type PolicySnapshot } from "../src/cloud/access-policy.js";
import { GraphOutcomeMailer, OutcomeEmailWorker, EmailRejectedError, EmailUncertainError, outcomeEmail, type OutcomeEmail, type OutcomeMailer } from "../src/cloud/email-notifications.js";
import { applicationOriginSchema, emailDraftSchema, emailSettingsSchema, emailTestRequestSchema, mailboxSchema, type EmailSettings } from "../src/email-models.js";
import { ConfiguredOutcomeMailer, allowedSmtpAddress } from "../src/cloud/smtp-mailer.js";
import { EmailTests } from "../src/cloud/email-tests.js";
import { runSigningCycle, processSigningEvent } from "../src/signing/cycle.js";
import { WorkerEvents, type WorkerEvent, type WorkerEventRepository } from "../src/workers/events.js";
import nodemailer from "nodemailer";
import type SMTPTransport from "nodemailer/lib/smtp-transport/index.js";
import { createServer, type Socket } from "node:net";
import { baselineScannerVersions } from "../src/scanner-models.js";
import { withOperationalExecution } from "../src/operations.js";
import { operationalEventSchema } from "../src/operational-models.js";

const actor: CloudActor = { tenantId: "11111111-1111-4111-8111-111111111111",
  objectId: "22222222-2222-4222-8222-222222222222", displayName: "Test Requestor", roles: ["Submitter"] };
const workerId = "33333333-3333-4333-8333-333333333333";

test("approver audit view translates approval events while preserving the original evidence", () => {
  const approvalEvent = {
    id: "44444444-4444-4444-8444-444444444444",
    occurredAt: "2026-11-09T15:00:00.000Z",
    actor: { tenantId: actor.tenantId, objectId: actor.objectId, displayName: "Alex Approver", roles: ["Approver"] },
    submissionId: "55555555-5555-4555-8555-555555555555",
    action: "approval.approved",
    sha256: "a".repeat(64),
    sequence: 21,
    release: {
      decisionId: "66666666-6666-4666-8666-666666666666",
      decisionSha256: "b".repeat(64),
      evidenceSha256: "c".repeat(64),
      mode: "MANUAL",
      decision: "APPROVE",
      comment: "Die Abhängigkeiten wurden geprüft.",
    },
  };
  const view = approvalAuditView({ events: [approvalEvent] });
  assert.equal(view.entries.length, 1);
  assert.equal(view.entries[0]?.action, "Freigabe erteilt");
  assert.equal(view.entries[0]?.summary, "Ein Approver hat die Einreichung freigegeben.");
  assert.equal(view.entries[0]?.actor, "Alex Approver");
  assert.deepEqual(view.entries[0]?.details, [
    "Entscheidung: Freigegeben (manuell)",
    "Begründung: Die Abhängigkeiten wurden geprüft.",
  ]);
  assert.equal(view.entries[0]?.kind, "success");
  assert.ok(view.rawJson.includes("decisionSha256"));
  assert.throws(() => approvalAuditView({ events: [{ ...approvalEvent, action: "unknown.action" }] }));
});

test("auditor audit trail is chronological, grouped by phase and shows seconds, elapsed time and results", () => {
  const base = { actor: { tenantId: actor.tenantId, objectId: actor.objectId, displayName: "Kili Lucas" },
    submissionId: "55555555-5555-4555-8555-555555555555", sha256: "a".repeat(64) };
  const view = approvalAuditView({ events: [
    { ...base, id: "33333333-3333-4333-8333-333333333333", occurredAt: "2026-11-10T12:08:21.000Z", action: "securityAssessment.completed",
      sequence: 12, analysis: { engine: "AzureAIFoundry", engineVersion: "scanner-review-v5", findingCount: 0, risk: "Kein Sicherheitsrisiko erkannt" } },
    { ...base, id: "11111111-1111-4111-8111-111111111111", occurredAt: "2026-11-10T12:07:33.000Z", action: "submission.started", sequence: 0 },
    { ...base, id: "22222222-2222-4222-8222-222222222222", occurredAt: "2026-11-10T12:07:50.000Z", action: "staticAnalysis.completed",
      sequence: 6, analysis: { engine: "Semgrep", engineVersion: "1.184.0", findingCount: 2 } },
  ] });
  assert.deepEqual(view.entries.map(entry => entry.phase), ["Check-in", "Analyse", "Analyse"]);
  assert.deepEqual(view.entries.map(entry => entry.elapsed), ["+0 s", "+17 s", "+48 s"]);
  assert.match(view.entries[0]!.timeLabel, /\d{2}:\d{2}:\d{2}/, "time includes seconds");
  assert.equal(view.entries[1]!.summary, "Die Prüfung durch Semgrep ist abgeschlossen.");
  assert.deepEqual(view.entries[1]!.details, ["Prüfung: Semgrep 1.184.0", "Befunde: 2"]);
  assert.deepEqual(view.entries[2]!.details, ["Prüfung: KI-Sicherheitsbewertung (Azure AI Foundry) scanner-review-v5", "Befunde: 0",
    "Risikostufe: Kein Sicherheitsrisiko erkannt"]);
});

class Store implements AnalysisStore {
  readonly objects = new Map<string, Buffer>();
  readonly leased = new Set<string>();
  failCompletionAudit = false;
  failReport = false;
  renewals = 0;
  failRenewAfter: number | undefined;
  failSecretCompletionAudit = false;
  failSecretReport = false;
  failAssessmentReport = false;
  failAssessmentAudit = false;
  failReleaseAction: string | undefined;
  async put(container: Container, path: string, value: Buffer) {
    const key = `${container}/${path}`;
    if (this.objects.has(key)) throw new Error("duplicate");
    this.objects.set(key, Buffer.from(value));
  }
  async putIfAbsent(container: Container, path: string, value: Buffer) {
    if (container === "audit" && this.failReleaseAction && path.includes(this.failReleaseAction)) throw new Error("release audit unavailable");
    if (this.failAssessmentReport && container === "reports" && path.endsWith("/security-assessment.json")) throw new Error("assessment report unavailable");
    if (this.failAssessmentAudit && container === "audit" && path.includes("securityAssessment.completed")) throw new Error("assessment audit unavailable");
    if (this.failSecretReport && container === "reports" && path.endsWith("/gitleaks.json")) throw new Error("secret report unavailable");
    if (this.failSecretCompletionAudit && container === "audit" && path.includes("secretScan.completed")) throw new Error("secret audit unavailable");
    if (this.failReport && container === "reports" && path.endsWith("/psscriptanalyzer.json")) throw new Error("report unavailable");
    if (this.failCompletionAudit && container === "audit" && path.includes("staticAnalysis.completed")) throw new Error("audit unavailable");
    if (!this.objects.has(`${container}/${path}`)) await this.put(container, path, value);
  }
  async get(container: Container, path: string) {
    const value = this.objects.get(`${container}/${path}`);
    if (!value) throw new RestError("not found", { statusCode: 404 });
    return Buffer.from(value);
  }
  async list(container: Container, prefix: string, limit: number) {
    return [...this.objects.keys()].filter(key => key.startsWith(`${container}/${prefix}`))
      .map(key => key.slice(container.length + 1)).sort().slice(0, limit);
  }
  async listPage(container: Container, prefix: string, limit: number, _continuationToken?: string): ReturnType<AnalysisStore["listPage"]> {
    return { paths: await this.list(container, prefix, limit), continuationToken: null };
  }
  async isReady() { return true; }
  async tryLease(container: Container, path: string) {
    const key = `${container}/${path}`;
    if (this.leased.has(key)) return undefined;
    this.leased.add(key);
    return {
      renew: async () => {
        this.renewals++;
        if (!this.leased.has(key) || (this.failRenewAfter !== undefined && this.renewals > this.failRenewAfter)) throw new Error("lease lost");
      },
      release: async () => { this.leased.delete(key); },
      remove: async () => { this.objects.delete(key); this.leased.delete(key); },
    };
  }
}
class Queue implements AnalysisQueue {
  readonly messages: AnalysisMessage[] = [];
  readonly completed: string[] = [];
  readonly deferred: string[] = [];
  readonly poisoned: string[] = [];
  failSend = false;
  async send(id: string) {
    if (this.failSend) throw new Error("queue unavailable");
    this.messages.push({ id, receipt: "receipt", text: id, attempts: 1 });
  }
  async receive() { return this.messages.shift(); }
  async complete(message: AnalysisMessage) { this.completed.push(message.id); }
  async defer(message: AnalysisMessage) { this.deferred.push(message.id); }
  async quarantine(message: AnalysisMessage) { this.poisoned.push(message.id); }
}
function fixture() {
  const store = new Store();
  const queue = new Queue();
  const inputs: Buffer[] = [];
  const secretInputs: Buffer[] = [];
  const assessmentInputs: AssessmentInput[] = [];
  const result: AnalyzerResult = { engineVersion: PSSA_VERSION, powerShellVersion: "7.4",
    findings: [{ ruleName: "PSAvoidUsingWriteHost", severity: "Warning", message: "Use Write-Output",
      line: 1, column: 1, suppressed: false }] };
  const analyzer = { async analyze(value: Buffer) { inputs.push(Buffer.from(value)); return result; } };
  const secretResult: SecretScanResult = { engineVersion: GITLEAKS_VERSION, findings: [] };
  const secretScanner = { async analyze(value: Buffer) { secretInputs.push(Buffer.from(value)); return secretResult; } };
  const assessor = { deployment: "code-review", async assess(input: AssessmentInput) {
    assessmentInputs.push(input);
    const assessment: SecurityAssessment = {
      risk: input.pssa.status === "FAILED" || input.secrets.status === "FAILED"
        ? "Geringes Sicherheitsrisiko erkannt" : "Kein Sicherheitsrisiko erkannt",
      codeDescription: "Gibt einen Text aus.", reasoning: "Statische Auswertung der Datei und beider Scanner.",
      findings: [], scannerConsiderations: { PSScriptAnalyzer: "Warnungen und Status wurden beruecksichtigt.", Gitleaks: "Secret-Scan und Status wurden beruecksichtigt." },
    };
    return { assessment, model: "test-model-version" };
  } };
  const service = new CloudService(store, { async review() { throw new Error("Foundry must not run"); } }, "", 24000, true);
  return { store, queue, inputs, secretInputs, assessmentInputs, analyzer, secretScanner, assessor, service,
    worker: new AnalysisWorker(store, queue, analyzer, workerId, undefined, secretScanner, assessor) };
}
const details = { description: "Test", department: "IT" };

function workerEventFixture(queue: AnalysisQueue = new Queue()) {
  const pending = new Map<string, WorkerEvent>(), signing = new Queue();
  const repository: WorkerEventRepository = {
    async put(event) { pending.set(`${event.kind}/${event.id}`, event); },
    async remove(event) { pending.delete(`${event.kind}/${event.id}`); },
    async pending() { return [...pending.values()]; },
    async claim() { throw new Error("Not a queue-consumer fixture."); },
    async quarantine() { throw new Error("Unexpected event quarantine."); },
  };
  return { events: new WorkerEvents(repository, queue, signing), pending, signing };
}

test("event-mode check-in survives queue outage, processes only queued work and publishes signing after all analysis evidence", async () => {
  const value = fixture(), work = workerEventFixture(value.queue);
  value.service.workerEvents = work.events;
  value.queue.failSend = true;
  const upload = await value.service.checkIn("event.ps1", Buffer.from("Write-Output 'queued'"), actor, details);
  assert.equal(upload.status, "STORED");
  assert.ok(value.store.objects.has(`uploads/${upload.manifest.id}/original`));
  assert.equal(work.pending.size, 1);
  const worker = new AnalysisWorker(value.store, value.queue, value.analyzer, workerId, undefined,
    value.secretScanner, value.assessor, undefined, work.events);
  await worker.run();
  assert.equal(value.inputs.length, 0, "event mode never repopulates the queue by scanning reports");
  value.queue.failSend = false; await work.events.recover();
  await worker.run();
  assert.equal(value.inputs.length, 1);
  assert.equal(work.pending.has(`analysis/${upload.manifest.id}`), false);
  assert.equal(work.pending.has(`signing-analysis/${upload.manifest.id}`), true);
  assert.equal(work.signing.messages.length, 1);
  const release = await new ReleaseService(value.service, value.store).getSubmission(upload.manifest.id, actor);
  assert.ok(release.release.evidenceSha256, "the wake-up cannot precede audited analysis evidence");
  await worker.process({ id: "legacy", text: upload.manifest.id, receipt: "r", attempts: 1 });
  assert.equal(value.inputs.length, 1, "legacy UUID duplicates never rescan completed evidence");
  assert.equal(work.pending.size, 1);
  const interrupted = fixture(), recovery = workerEventFixture(interrupted.queue);
  interrupted.service.workerEvents = recovery.events;
  const saved = await interrupted.service.checkIn("recovery.ps1", Buffer.from("Write-Output 'resume'"), actor, details);
  const acquire = interrupted.store.tryLease.bind(interrupted.store);
  let cleanupFails = true;
  interrupted.store.tryLease = async (container, path) => {
    const lease = await acquire(container, path);
    return lease ? { ...lease, async remove() { if (cleanupFails) throw new Error("Cleanup interrupted."); await lease.remove(); } } : undefined;
  };
  const recoveringWorker = new AnalysisWorker(interrupted.store, interrupted.queue, interrupted.analyzer, workerId, undefined,
    interrupted.secretScanner, interrupted.assessor, undefined, recovery.events);
  const message = await interrupted.queue.receive(); assert.ok(message);
  await assert.rejects(recoveringWorker.process(message), /Cleanup interrupted/);
  assert.ok(recovery.pending.has(`analysis/${saved.manifest.id}`), "cleanup failure retains the analysis recovery intent");
  assert.equal(recovery.signing.messages.length, 0);
  cleanupFails = false; await recovery.events.recover(); await recoveringWorker.run();
  assert.equal(interrupted.inputs.length, 1, "interrupted cleanup does not rescan confirmed reports");
  assert.equal(recovery.pending.has(`analysis/${saved.manifest.id}`), false);
  const failed = fixture();
  failed.service.workerEvents = { async prepare() { throw new Error("Outbox unavailable."); } };
  await assert.rejects(failed.service.checkIn("event.ps1", Buffer.from("Write-Output 'blocked'"), actor, details), /nicht sicher abgeschlossen/);
  assert.equal((await failed.store.list("uploads", "", 10)).length, 0);
});

test("scanner versions stay bound to legacy and new submissions through mixed queues, retries and report reads", async () => {
  const value = fixture();
  const legacy = await value.service.checkIn("legacy.ps1", Buffer.from("param()\n"), actor, details);
  let versions = { PSScriptAnalyzer: "1.26.0", Semgrep: "1.200.0", Gitleaks: "8.31.0" };
  value.service.scannerSettings = { async versions() { return { ...versions }; } };
  const modern = await value.service.checkIn("modern.ps1", Buffer.from("param()\n"), actor, details);
  const python = await value.service.checkIn("modern.py", Buffer.from("pass\n"), actor, details);
  versions = { PSScriptAnalyzer: "1.27.0", Semgrep: "1.201.0", Gitleaks: "8.32.0" };
  const seen: string[] = [];
  const worker = new AnalysisWorker(value.store, value.queue, {
    async analyze(_bytes, _signal, version = baselineScannerVersions.PSScriptAnalyzer) {
      seen.push(`PSScriptAnalyzer:${version}`); return { engineVersion: version, powerShellVersion: "7.4", findings: [] };
    },
  }, workerId, undefined, {
    async analyze(_bytes, _signal, _filename, version = baselineScannerVersions.Gitleaks) {
      seen.push(`Gitleaks:${version}`); return { engineVersion: version, findings: [] };
    },
  }, { ...value.assessor, async assess(input) {
    const result = await value.assessor.assess(input);
    result.assessment.scannerConsiderations = input.pssa.engine === "Semgrep"
      ? { Semgrep: "Alle Befunde geprueft.", Gitleaks: "Alle Befunde geprueft." }
      : { PSScriptAnalyzer: "Alle Befunde geprueft.", Gitleaks: "Alle Befunde geprueft." };
    return result;
  } }, {
    async analyze(_bytes, _signal, _filename, version = baselineScannerVersions.Semgrep) {
      seen.push(`Semgrep:${version}`); return { engineVersion: version, findings: [] };
    },
  });
  assert.equal(legacy.manifest.scannerVersions, undefined);
  assert.equal(modern.manifest.scannerVersions?.PSScriptAnalyzer, "1.26.0");
  for (const upload of [legacy, modern, python]) {
    await worker.process(message(upload.manifest.id));
    await worker.process(message(upload.manifest.id));
    const report = await value.service.getSubmission(upload.manifest.id, actor);
    assert.ok("securityAssessment" in report);
    assert.equal(report.securityAssessment?.state, "COMPLETED");
  }
  assert.deepEqual(seen, ["PSScriptAnalyzer:1.25.0", "Gitleaks:8.30.1", "PSScriptAnalyzer:1.26.0", "Gitleaks:8.31.0", "Semgrep:1.200.0", "Gitleaks:8.31.0"]);
  const path = `reports/${staticReportPath(modern.manifest.id)}`;
  const forged = JSON.parse(value.store.objects.get(path)!.toString());
  forged.engineVersion = forged.result.engineVersion = "1.27.0";
  value.store.objects.set(path, Buffer.from(JSON.stringify(forged)));
  await assert.rejects(worker.process(message(modern.manifest.id)), /Ungueltige abgeschlossene Analyse/);
  await assert.rejects(value.service.getSubmission(modern.manifest.id, actor), /Scanner|Analyse|Version|Bericht/);
});

test("check-ins bind model selection before queuing and preserve it through analysis and report retries", async () => {
  const value = fixture();
  let selected = "review-first";
  value.service.analysisSettings = { async deployment() { return selected; } };
  const first = await value.service.checkIn("first.ps1", Buffer.from("Write-Host 'test'\n"), actor, details);
  selected = "review-next";
  const second = await value.service.checkIn("second.ps1", Buffer.from("Write-Host 'test'\n"), actor, details);
  selected = "review-third";
  assert.equal(first.manifest.analysisDeployment, "review-first");
  assert.equal(second.manifest.analysisDeployment, "review-next");
  await value.queue.send(first.manifest.id);
  await value.queue.send(second.manifest.id);
  const message = await value.queue.receive();
  assert.ok(message);
  value.store.failAssessmentAudit = true;
  await assert.rejects(value.worker.process(message), /assessment audit unavailable/);
  assert.equal(value.assessmentInputs[0]?.deployment, "review-first");
  value.store.failAssessmentAudit = false;
  await value.worker.process(message);
  assert.equal(value.assessmentInputs.length, 1, "a retry confirms the existing report without switching model");
  const next = await value.queue.receive();
  assert.ok(next);
  await value.worker.process(next);
  assert.deepEqual(value.assessmentInputs.map(input => input.deployment), ["review-first", "review-next"]);
  for (const upload of [first, second]) {
    const report = assessmentReportSchema.parse(JSON.parse((await value.store.get("reports", assessmentReportPath(upload.manifest.id))).toString()));
    assert.equal(report.deployment, upload.manifest.analysisDeployment);
  }
  const path = `reports/${assessmentReportPath(first.manifest.id)}`;
  const mismatched = JSON.parse(value.store.objects.get(path)!.toString());
  mismatched.deployment = "review-other";
  value.store.objects.set(path, Buffer.from(JSON.stringify(mismatched)));
  await assert.rejects(value.worker.process(message), /Ungueltige abgeschlossene KI-Bewertung/);
});

test("1 MiB check-in recovers from Foundry throttling with full scanner coverage and automatic low-risk signing", async () => {
  const { service, store, queue, analyzer, secretScanner, inputs, secretInputs } = fixture();
  const original = Buffer.from("# " + "x".repeat(MAX_FILE_BYTES - 2));
  let foundryCalls = 0;
  const assessor = new FoundrySecurityAssessor({
    foundryEndpoint: "https://test-only.openai.azure.com", deployment: "code-review", maxCodeCharacters: 24000,
  }, { async getToken() { return { token: "test-only", expiresOnTimestamp: Date.now() + 60000 }; } }, async () => {
    if (++foundryCalls === 1) return new Response(null, { status: 429, headers: { "retry-after-ms": "0" } });
    return Response.json({
    model: "test-model-version", choices: [{ finish_reason: "stop", message: { content: JSON.stringify({
      risk: securityRiskLevels[0], codeDescription: "Kommentar.", reasoning: "Keine konkreten Befunde.",
      findings: [], scannerConsiderations: { PSScriptAnalyzer: "Stilhinweis.", Gitleaks: "Keine Befunde." },
    }), refusal: null } }],
    });
  });
  const worker = new AnalysisWorker(store, queue, analyzer, workerId, undefined, secretScanner, assessor);
  const upload = await service.checkIn("large.ps1", original, actor, details);
  await worker.process(message(upload.manifest.id));
  assert.deepEqual(inputs, [original]);
  assert.deepEqual(secretInputs, [original]);
  assert.deepEqual(await store.get("uploads", `${upload.manifest.id}/original`), original);
  const reportBytes = await store.get("reports", assessmentReportPath(upload.manifest.id));
  const report = assessmentReportSchema.parse(JSON.parse(reportBytes.toString()));
  assert.equal(report.status, "COMPLETED");
  assert.equal(report.coverage?.sourceCharacters, original.length);
  assert.ok(report.coverage && report.coverage.chunks.length > 1);
  assert.equal(foundryCalls, report.coverage.chunks.length + 1);
  const event = (await service.listAudit(upload.manifest.id)).find(event => event.action === "securityAssessment.completed");
  assert.equal(event?.analysis?.reportSha256, digest(reportBytes));
  const releases = new ReleaseService(service, store);
  const status = await releases.getSubmission(upload.manifest.id, actor);
  assert.equal(status.release.state, "QUEUED");
  assert.equal(status.release.risk, securityRiskLevels[1]);
  assert.equal(status.release.downloadAvailable, false);
  assert.ok(auditAnalysisView(status).cards[2]?.fields.some(([label]) => label === "Vollstaendig analysierte Abschnitte"));
  let signs = 0;
  const signer: ScriptSigner = {
    async selectCertificate() { return { name: "Synthetic signer", certificateId: "https://kv-test.vault.azure.net/certificates/cs-test/1",
      keyId: "https://kv-test.vault.azure.net/keys/cs-test/1", der: "synthetic-public-only", thumbprint: "A".repeat(64),
      expiresAt: "2099-01-01T00:00:00.000Z" }; },
    async sign(bytes) { signs++; return Buffer.concat([bytes, Buffer.from("\r\n# synthetic test signature")]); },
    async verify(bytes, signed) { assert.deepEqual(signed, Buffer.concat([bytes, Buffer.from("\r\n# synthetic test signature")])); },
  };
  await releases.process(upload.manifest.id, signingActor, signer);
  const signed = await releases.getSubmission(upload.manifest.id, actor);
  assert.equal(signed.release.state, "SIGNED");
  assert.equal(signed.release.mode, "AUTOMATIC");
  assert.equal(signs, 1);
  assert.deepEqual(await store.get("reports", assessmentReportPath(upload.manifest.id)), reportBytes);
});

test("a failed AI chunk cannot persist partial success or bypass full-file analysis with manual approval", async () => {
  const { service, store, queue, analyzer, secretScanner } = fixture();
  let calls = 0;
  const assessor = new FoundrySecurityAssessor({
    foundryEndpoint: "https://test-only.openai.azure.com", deployment: "code-review", maxCodeCharacters: 24000,
  }, { async getToken() { return { token: "test-only", expiresOnTimestamp: Date.now() + 60000 }; } }, async () => {
    calls++;
    if (calls > 1) return new Response("synthetic-output-must-not-leak", { status: 429 });
    return Response.json({ model: "test-model-version", choices: [{ finish_reason: "stop", message: { content: JSON.stringify({
      risk: securityRiskLevels[0], codeDescription: "Kommentar.", reasoning: "Keine konkreten Befunde.",
      findings: [], scannerConsiderations: { PSScriptAnalyzer: "Geprueft.", Gitleaks: "Geprueft." },
    }), refusal: null } }] });
  });
  const worker = new AnalysisWorker(store, queue, analyzer, workerId, undefined, secretScanner, assessor);
  const upload = await service.checkIn("large.ps1", Buffer.from("# " + "x".repeat(50000)), actor, details);
  await worker.process(message(upload.manifest.id));
  const bytes = await store.get("reports", assessmentReportPath(upload.manifest.id));
  const report = assessmentReportSchema.parse(JSON.parse(bytes.toString()));
  assert.equal(report.status, "FAILED");
  assert.equal(report.assessment, undefined);
  assert.equal(report.coverage, undefined);
  assert.ok(!bytes.toString().includes("synthetic-output"));
  assert.ok((await service.listAudit(upload.manifest.id)).some(event => event.action === "securityAssessment.failed"));
  const releases = new ReleaseService(service, store);
  assert.equal((await releases.getSubmission(upload.manifest.id, actor)).release.state, "AWAITING_ANALYSIS");
  await assert.rejects(releases.decide(upload.manifest.id, { ...actor, roles: ["Approver"] }, {
    action: "APPROVE", comment: "Trotzdem freigeben", sourceSha256: upload.manifest.sha256,
    evidenceSha256: "a".repeat(64),
    acknowledgeIncompleteAnalysis: true,
  }), ReleaseConflictError);
  assert.equal([...store.objects.keys()].some(path => path.startsWith("decisions/")), false);
});

test("Semgrep reports reject parser errors, skipped originals and version mismatches", () => {
  const input = "source.py";
  const report = { version: SEMGREP_VERSION, errors: [], paths: { scanned: [input] }, results: [] };
  assert.deepEqual(parseSemgrepReport(report, input), { engineVersion: SEMGREP_VERSION, findings: [] });
  for (const invalid of [
    { ...report, version: "wrong" }, { ...report, errors: [{ type: "ParseError" }] }, { ...report, skipped_rules: ["unsupported"] },
    { ...report, paths: { scanned: [] } }, { ...report, paths: { scanned: [input], skipped: [{ path: input }] } },
    { ...report, paths: { scanned: ["different.py"] } },
  ]) assert.throws(() => parseSemgrepReport(invalid, input));
});

test("PowerShell scripts, modules and manifests retain their format through analysis, assessment and audited Authenticode downloads", async t => {
  const certificateFixture = await signingCertificateFixture();
  t.after(certificateFixture.cleanup);
  for (const [filename, code, downloadName] of [
    ["Example.PS1", "Write-Output 'hello'\n", "Example.signed.ps1"],
    ["Example.psm1", "function Get-Example { 'hello' }\r\nExport-ModuleMember -Function Get-Example\r\n", "Example.signed.psm1"],
    ["Example.PSD1", "@{ RootModule = 'Example.psm1'; ModuleVersion = '1.0.0' }\n", "Example.signed.psd1"],
  ] as const) {
    const value = fixture();
    const original = Buffer.from(`\ufeff${code}`);
    let scans = 0, signs = 0;
    const worker = new AnalysisWorker(value.store, value.queue, {
      async analyze(bytes, _signal, version, name) {
        scans++;
        assert.deepEqual(bytes, original);
        assert.equal(version, PSSA_VERSION);
        assert.equal(name, filename);
        return { engineVersion: PSSA_VERSION, powerShellVersion: "7.4", findings: [] };
      },
    }, workerId, undefined, value.secretScanner, value.assessor, {
      async analyze() { throw new Error("PowerShell module must not be sent to Semgrep."); },
    });
    const upload = await value.service.checkIn(filename, original, actor, details);
    const id = upload.manifest.id;
    assert.equal(upload.manifest.staticAnalysis, "PSScriptAnalyzer");
    await worker.process(message(id));
    await worker.process(message(id));
    assert.equal(scans, 1);
    assert.deepEqual(value.secretInputs, [original]);
    assert.equal(value.assessmentInputs.length, 1);
    assert.equal(value.assessmentInputs[0]?.filename, filename);
    assert.equal(value.assessmentInputs[0]?.code, code);
    assert.equal(value.assessmentInputs[0]?.pssa.engine, "PSScriptAnalyzer");
    const releases = new ReleaseService(value.service, value.store);
    const signed = Buffer.concat([original, Buffer.from("\r\n# synthetic test signature")]);
    const signer: ScriptSigner = {
      async selectCertificate() { return certificateFixture.certificate; },
      async sign(bytes, _certificate, _signal, name) {
        signs++;
        assert.equal(name, filename);
        assert.deepEqual(bytes, original);
        return signed;
      },
      async verify(bytes, artifact, _certificate, _signal, name) {
        assert.equal(name, filename);
        assert.deepEqual(bytes, original);
        assert.deepEqual(artifact, signed);
      },
    };
    await releases.process(id, signingActor, signer);
    await releases.process(id, signingActor, signer);
    assert.equal(signs, 1);
    const status = await releases.getSubmission(id, actor);
    assert.equal(status.release.state, "SIGNED");
    assert.equal(status.release.signatureFormat, "AUTHENTICODE");
    const download = await releases.download(id, actor);
    assert.equal(download.filename, downloadName);
    assert.deepEqual(download.bytes, signed);
    await assert.rejects(releases.download(id, actor, "original"), /Separater Originaldownload/);
    const audit = await value.service.listAudit(id);
    assert.ok(audit.some(event => event.action === "securityAssessment.completed"));
    assert.ok(audit.some(event => event.action === "signing.completed" && event.release?.artifactSha256 === digest(signed)));
  }
});

test("Python, Java and JavaScript complete analysis, audited signing and byte-exact separate downloads", async t => {
  const certificateFixture = await signingCertificateFixture();
  t.after(certificateFixture.cleanup);
  const { certificate, privateKey } = certificateFixture;
  for (const [filename, code] of [
    ["hello.py", "\ufeffprint('hallo')\r\n"], ["Hello.java", "class Hello {}\n"], ["hello.JS", "console.log('hallo');\n"],
  ] as const) {
    const value = fixture();
    const original = Buffer.from(code);
    let scans = 0;
    let signatures = 0;
    const sourceAnalyzer = { async analyze(bytes: Buffer, _signal: AbortSignal, name: string): Promise<AnalyzerResult> {
      scans++;
      assert.deepEqual(bytes, original); assert.equal(name, filename);
      return { engineVersion: SEMGREP_VERSION, findings: filename.endsWith(".java")
        ? [{ ruleName: "java-process", severity: "Warning", message: "Synthetic", line: 1, column: 1, suppressed: false }] : [] };
    } };
    const worker = new AnalysisWorker(value.store, value.queue, value.analyzer, workerId, undefined, value.secretScanner, {
      deployment: "code-review",
      async assess(input) {
        assert.equal(input.pssa.engine, "Semgrep");
        return { model: "test-model", assessment: { risk: securityRiskLevels[0], codeDescription: "Testdatei.",
          reasoning: "Statische Auswertung.", findings: [], scannerConsiderations: { Semgrep: "Geprueft.", Gitleaks: "Geprueft." } } };
      },
    }, sourceAnalyzer);
    const upload = await value.service.checkIn(filename, original, actor, details);
    const id = upload.manifest.id;
    assert.equal(upload.manifest.staticAnalysis, "Semgrep");
    await worker.process(message(id));
    await worker.process(message(id));
    assert.equal(scans, 1);
    assert.equal(value.inputs.length, 0, "PowerShell must never analyze another language");
    const status = await value.service.getSubmission(id, actor);
    assert.ok("staticAnalysis" in status && status.staticAnalysis?.state === "COMPLETED");
    assert.equal(auditAnalysisView(status).cards[0]?.title, "Semgrep");
    assert.ok(auditAnalysisView(status).cards[2]?.fields.some(([label]) => label === "Einordnung Semgrep"));
    const releases = new ReleaseService(value.service, value.store);
    await assert.rejects(releases.download(id, actor));
    if (filename.endsWith(".java")) {
      const pending = (await releases.getSubmission(id, approver)).release;
      assert.equal(pending.state, "QUEUED");
      assert.equal(pending.risk, securityRiskLevels[1]);
      await releases.decide(id, approver, { action: "APPROVE", sourceSha256: pending.sourceSha256,
        evidenceSha256: pending.evidenceSha256!, comment: "Scanner und KI geprueft." });
    }
    const signer: ScriptSigner = {
      async selectCertificate() { return certificate; },
      async sign(bytes, _certificate, _signal, name) {
        signatures++; assert.equal(name, filename);
        return Buffer.from(JSON.stringify({ format: "codesigning-detached-v1", algorithm: "RS256",
          sourceSha256: digest(bytes), certificateDer: certificate.der, certificateSha256: certificate.thumbprint,
          signature: sign("RSA-SHA256", bytes, privateKey).toString("base64") }));
      },
      async verify(bytes, signed) { verifyDetachedSignature(bytes, signed, certificate); },
    };
    await releases.process(id, signingActor, signer);
    await releases.process(id, signingActor, signer);
    assert.equal(signatures, 1);
    const release = (await releases.getSubmission(id, actor)).release;
    assert.equal(release.state, "SIGNED"); assert.equal(release.signatureFormat, "DETACHED");
    if (filename.endsWith(".java")) assert.equal(release.approverName, approver.displayName);
    else assert.equal(release.approverName, undefined);
    const sidecar = await releases.download(id, actor);
    assert.equal(sidecar.filename, `${filename}.sig.json`);
    const source = await releases.download(id, actor, "original");
    assert.equal(source.filename, filename); assert.deepEqual(source.bytes, original);
    verifyDetachedSignature(source.bytes, sidecar.bytes, certificate);
    await assert.rejects(releases.download(id, approver, "original"));
    await assert.rejects(releases.download(id, { ...actor, objectId: approver.objectId }));
    if (filename.endsWith(".py")) {
      let identity = actor;
      const config = readCloudConfig({
        ENTRA_TENANT_ID: actor.tenantId, ENTRA_CLIENT_ID: workerId, AZURE_SUBSCRIPTION_ID: actor.tenantId,
        AZURE_RESOURCE_GROUP: "RD-CodeSigning", AZURE_STORAGE_ACCOUNT: "teststorage",
        ENTRA_REQUESTOR_GROUP_ID: "44444444-4444-4444-8444-444444444444",
        ENTRA_APPROVER_GROUP_ID: "55555555-5555-4555-8555-555555555555",
        ENTRA_AUDITOR_GROUP_ID: "66666666-6666-4666-8666-666666666666",
        FOUNDRY_ENDPOINT: "https://test-only.openai.azure.com", FOUNDRY_DEPLOYMENT: "code-review",
        SIGNING_ENABLED: "true", KEY_VAULT_URI: "https://kv-test.vault.azure.net/",
      });
      const server = createApp({ cloud: { config, service: value.service, releases, platformAuthentication: false,
        authenticator: { async authenticate() { return identity; } },
        groups: { async getRoles() { return identity.roles; }, async isReady() { return true; } } } }).listen(0, "127.0.0.1");
      await once(server, "listening");
      const address = server.address(); assert.ok(address && typeof address !== "string");
      const url = `http://127.0.0.1:${address.port}/api/submissions/${id}`;
      try {
        const download = await fetch(`${url}/original`);
        assert.equal(download.status, 200); assert.equal(download.headers.get("cache-control"), "no-store");
        assert.match(download.headers.get("content-disposition")!, /hello\.py/);
        assert.deepEqual(Buffer.from(await download.arrayBuffer()), original);
        const signature = await fetch(`${url}/signed`);
        assert.equal(signature.status, 200); assert.match(signature.headers.get("content-disposition")!, /hello\.py\.sig\.json/);
        verifyDetachedSignature(original, Buffer.from(await signature.arrayBuffer()), certificate);
        identity = approver;
        assert.equal((await fetch(`${url}/original`)).status, 403);
        assert.equal((await fetch(`${url}/signed`)).status, 403);
      } finally { await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
    }
    value.store.objects.set(`signed/${id}/signature.json`, Buffer.from("{}"));
    await assert.rejects(releases.download(id, actor));
    await assert.rejects(releases.download(id, actor, "original"));
  }
});

const approver: CloudActor = { ...actor, objectId: "77777777-7777-4777-8777-777777777777", roles: ["Approver"] };
const auditor: CloudActor = { ...actor, objectId: "99999999-9999-4999-8999-999999999999", roles: ["Audit.Reader"] };
const signingActor: CloudActor = { tenantId: actor.tenantId, objectId: "88888888-8888-4888-8888-888888888888", roles: [] };
async function releaseFixture(rank = 0, options: { findings?: AnalyzerResult["findings"]; code?: string; engineVersion?: string;
  failStatic?: boolean; failSecrets?: boolean; failAssessment?: boolean; automaticSigningEnabled?: boolean;
  automaticSigningMode?: AutomaticSigningMode;
  binding?: CertificateBinding; timestampUrl?: string } = {}) {
  const value = fixture();
  if (options.binding) { const binding = options.binding; value.service.certificateBindings = { async resolve() { return binding; } }; }
  if (options.timestampUrl) { const url = options.timestampUrl; value.service.timestampSettings = { async timestampUrl() { return url; } }; }
  value.analyzer.analyze = async () => {
    if (options.failStatic) throw new Error("Synthetic scanner crash");
    return { engineVersion: PSSA_VERSION, powerShellVersion: "7.4", findings: options.findings ?? [] };
  };
  if (options.failSecrets) value.secretScanner.analyze = async () => { throw new Error("Synthetic secret scanner crash"); };
  const assess = value.assessor.assess.bind(value.assessor);
  value.assessor.assess = async input => {
    if (options.failAssessment) throw new Error("Synthetic Foundry outage");
    const result = await assess(input);
    result.assessment.risk = securityRiskLevels[rank]!;
    if (rank === 3) result.assessment.findings = [{ risk: securityRiskLevels[3], line: 1, codeExcerpt: "Write-Output",
      explanation: "Synthetischer Befund mit mindestens vierzig Zeichen nachvollziehbarer Testbegruendung.", recommendation: "Manuell pruefen." }];
    return result;
  };
  const upload = await value.service.checkIn("release.ps1", Buffer.from(options.code ?? "Write-Output 'test'"), actor, details);
  const request = { id: upload.manifest.id, receipt: "r", text: upload.manifest.id, attempts: 1 };
  if (options.engineVersion) {
    value.store.failAssessmentAudit = true;
    await assert.rejects(value.worker.process(request), /assessment audit unavailable/);
    const path = `reports/${assessmentReportPath(upload.manifest.id)}`;
    const report = JSON.parse(value.store.objects.get(path)!.toString("utf8"));
    report.engineVersion = options.engineVersion;
    value.store.objects.set(path, Buffer.from(JSON.stringify(report)));
    value.store.failAssessmentAudit = false;
  }
  await value.worker.process(request);
  let signs = 0;
  const selected: (string | undefined)[] = [];
  const control: { certificateExpired: boolean; signerRejects: boolean; timestamp?: TimestampOutcome } = { certificateExpired: false, signerRejects: false };
  const signer: ScriptSigner = {
    async selectCertificate(certificateId) {
      selected.push(certificateId);
      if (control.signerRejects) throw new SigningCertificateError("Das mit der Code-Signing-Requestor-Gruppe verknuepfte Zertifikat ist am 1.1.2026 abgelaufen. Signierung abgebrochen; Zertifikat erneuern und die Datei neu einreichen.");
      return { name: "Synthetic signer", certificateId: "https://kv-test.vault.azure.net/certificates/cs-test/1",
      keyId: "https://kv-test.vault.azure.net/keys/cs-test/1", der: "synthetic-public-only", thumbprint: "A".repeat(64), expiresAt: "2099-01-01T00:00:00Z" }; },
    async sign(original, _certificate, _signal, _filename, timestampUrl) {
      signs++;
      const bytes = Buffer.concat([original, Buffer.from("\r\n# synthetic test signature")]);
      return timestampUrl ? { bytes, timestamp: control.timestamp ?? { status: "GRANTED", authority: timestampUrl, time: "2026-11-11T07:00:00.000Z" } } : bytes;
    },
    async verify(original, signed) { assert.deepEqual(signed, Buffer.concat([original, Buffer.from("\r\n# synthetic test signature")])); },
  };
  const releases = new ReleaseService(value.service, value.store, { async assertNotExpired(name) {
    if (control.certificateExpired) throw new CertificateBindingError(`Zertifikat „${name}“ ist abgelaufen. Approval und Signierung abgebrochen.`);
  } }, options.automaticSigningEnabled === undefined && options.automaticSigningMode === undefined ? undefined : { async read() {
    return { revision: "fixture", groups: { requestor: [], approver: [], auditor: [],
      automaticSigningEnabled: options.automaticSigningEnabled, automaticSigningMode: options.automaticSigningMode }, updatedAt: null };
  } });
  const view = await releases.getSubmission(upload.manifest.id, approver);
  const decision = { sourceSha256: view.release.sourceSha256, evidenceSha256: view.release.evidenceSha256!, comment: "Scanner und KI geprueft." };
  return { ...value, releases, signer, id: upload.manifest.id, decision, signs: () => signs, selected, control };
}

function emailFixture(value: Awaited<ReturnType<typeof releaseFixture>>) {
  let time = Date.now();
  const settings: EmailSettings = { enabled: true, sender: "codesigning@example.com", activeFrom: "1970-01-01T00:00:00.000Z",
    applicationOrigin: "https://codesigning.example.com" };
  const sent: OutcomeEmail[] = [];
  const lookups: string[] = [];
  const mailer: OutcomeMailer = {
    async user(id) { lookups.push(id); return { mail: id === actor.objectId ? "requestor@example.com" : "approver@example.com", displayName: "Directory Approver" }; },
    async send(message) { sent.push(message); },
  };
  const policies: AccessPolicyReader = { async read() {
    return { revision: "email", groups: { requestor: [], approver: [], auditor: [], emailNotifications: settings }, updatedAt: null };
  } };
  return { settings, sent, mailer, lookups, advance: (milliseconds: number) => { time += milliseconds; },
    worker: new OutcomeEmailWorker(value.store, policies, value.releases, mailer, actor.tenantId, () => new Date(time)) };
}

test("operational trace follows one check-in through analysis, manual approval, verified signing and receipted mail without duplicate success", async context => {
  const lines: string[] = [];
  for (const method of ["log", "warn", "error"] as const) context.mock.method(console, method, (line: string) => { lines.push(line); });
  const value = await releaseFixture(2, { automaticSigningMode: "manual" });
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  const executionId = randomUUID(), emails = emailFixture(value);
  await withOperationalExecution(executionId, async () => {
    await value.releases.process(value.id, signingActor, value.signer);
    await emails.worker.process(value.id);
    await value.releases.process(value.id, signingActor, value.signer);
    await emails.worker.process(value.id);
  });
  const events = lines.map(line => operationalEventSchema.parse(JSON.parse(line)));
  assert.ok(events.every(event => event.correlationId === value.id));
  for (const code of ["web.submissionStarted", "web.submissionStored", "web.analysisQueued", "web.approvalRecorded",
    "analysis.scanStarted", "analysis.scanCompleted", "signer.signStarted", "signer.signCompleted", "signer.mailStarted", "signer.mailAccepted"]) {
    assert.ok(events.some(event => event.code === code), code);
  }
  assert.equal(events.filter(event => event.code === "analysis.scanCompleted").length, 3);
  assert.ok(events.filter(event => event.code === "analysis.scanCompleted").every(event => event.findingCount === 0 && event.durationMs !== undefined));
  const stages = ["certificateSelection", "sourceVerification", "signatureCreation", "signatureVerification",
    "artifactStorage", "signatureVerification", "signingAudit"];
  for (const code of ["signer.stepStarted", "signer.stepCompleted"]) assert.deepEqual(events.filter(event => event.code === code).map(event => event.stage), stages);
  assert.ok(events.filter(event => event.component === "signer").every(event => event.executionId === executionId));
  assert.equal(events.filter(event => event.code === "signer.signCompleted").length, 1);
  const accepted = events.filter(event => event.code === "signer.mailAccepted");
  assert.equal(accepted.length, 1); assert.equal(accepted[0]?.notification, "signed");
  assert.equal(accepted[0]?.requestId, events.find(event => event.code === "signer.mailStarted")?.requestId);
  assert.equal(value.signs(), 1); assert.equal(emails.sent.length, 1);
  assert.doesNotMatch(lines.join("\n"), /release\.ps1|Test Requestor|Scanner und KI|requestor@example|synthetic-public|certificateId/);
});

test("signing diagnostics identify certificate/audit failure and recovery never logs completion before confirmed evidence", async context => {
  const lines: string[] = [];
  for (const method of ["log", "warn", "error"] as const) context.mock.method(console, method, (line: string) => { lines.push(line); });
  const rejected = await releaseFixture();
  rejected.control.signerRejects = true;
  await rejected.releases.process(rejected.id, signingActor, rejected.signer);
  const certificateFailure = lines.map(line => operationalEventSchema.parse(JSON.parse(line)))
    .find(event => event.code === "signer.signFailed");
  assert.equal(certificateFailure?.stage, "certificateSelection");
  assert.equal(certificateFailure?.failure, "certificate");
  assert.equal(certificateFailure?.correlationId, rejected.id);
  lines.length = 0;
  const value = await releaseFixture();
  value.store.failReleaseAction = "signing.completed";
  await assert.rejects(value.releases.process(value.id, signingActor, value.signer), /release audit/);
  let events = lines.map(line => operationalEventSchema.parse(JSON.parse(line)));
  assert.equal(events.some(event => event.code === "signer.signCompleted"), false);
  assert.equal(events.find(event => event.code === "signer.signFailed")?.stage, "signingAudit");
  value.store.failReleaseAction = undefined;
  await value.releases.process(value.id, signingActor, value.signer);
  events = lines.map(line => operationalEventSchema.parse(JSON.parse(line)));
  assert.ok(events.some(event => event.code === "signer.artifactReused"));
  assert.equal(events.filter(event => event.code === "signer.signCompleted").length, 1);
  assert.equal(value.signs(), 1);
});

test("mail diagnostics correlate confirmed rejection and blocked uncertain resend without leaking exception or message content", async context => {
  const lines: string[] = [];
  for (const method of ["log", "warn", "error"] as const) context.mock.method(console, method, (line: string) => { lines.push(line); });
  for (const uncertain of [false, true]) {
    const value = await releaseFixture(), emails = emailFixture(value);
    await value.releases.process(value.id, signingActor, value.signer);
    let attempts = 0;
    emails.mailer.send = async () => {
      attempts++;
      throw uncertain ? new EmailUncertainError("private-message-token@example.com")
        : new EmailRejectedError(429, 3600, "private-message-token@example.com");
    };
    lines.length = 0;
    await assert.rejects(emails.worker.process(value.id));
    if (uncertain) await assert.rejects(emails.worker.process(value.id), EmailUncertainError);
    else assert.equal(await emails.worker.process(value.id), "waiting");
    const events = lines.map(line => operationalEventSchema.parse(JSON.parse(line)));
    const failures = events.filter(event => event.code === (uncertain ? "signer.mailUnconfirmed" : "signer.mailRejected"));
    assert.ok(failures.length); assert.equal(attempts, 1);
    assert.ok(failures.every(event => event.requestId === events[0]?.requestId && event.correlationId === value.id && event.attempt === 1));
    assert.equal(events.some(event => event.code === "signer.mailAccepted"), false);
    if (uncertain) assert.ok(failures.every(event => event.failure === "uncertain"));
    else {
      assert.equal(failures[0]?.httpStatus, 429); assert.equal(failures[0]?.failure, "throttled");
      assert.equal(failures[0]?.retryAfterSeconds, 3600);
    }
    assert.doesNotMatch(lines.join("\n"), /private-message-token|@example|release\.ps1|subject|outcomeSha256/);
  }
});

test("event signing still requires confirmed approvals, delivers pending/outcome notifications once and recovers interrupted decisions", async () => {
  for (const action of ["APPROVE", "DENY"] as const) {
    const value = await releaseFixture(2, { automaticSigningMode: "manual" }), work = workerEventFixture();
    const emails = emailFixture(value);
    emails.settings.approverAddress = "approver@example.com";
    const options = { store: value.store, events: work.events, tenantId: actor.tenantId,
      sign: (id: string) => value.releases.process(id, signingActor, value.signer),
      view: value.releases.getSubmission.bind(value.releases),
      notify: emails.worker.process.bind(emails.worker),
      async test() { throw new Error("Not an email-test event."); } };
    assert.equal(await processSigningEvent({ kind: "signing-analysis", id: value.id }, options), true);
    assert.equal(value.signs(), 0); assert.equal(emails.sent.length, 1);
    value.releases.workerEvents = work.events;
    value.store.failReleaseAction = action === "APPROVE" ? "approval.approved" : "approval.denied";
    await assert.rejects(value.releases.decide(value.id, approver, { ...value.decision, action }), /audit unavailable/);
    assert.equal(work.signing.messages.length, 0, "an unconfirmed decision is not published");
    assert.ok(work.pending.has(`signing-decision/${value.id}`));
    await assert.rejects(processSigningEvent({ kind: "signing-decision", id: value.id }, options), /unconfirmed/);
    assert.equal(value.signs(), 0);
    value.store.failReleaseAction = undefined;
    await value.releases.decide(value.id, approver, { ...value.decision, action });
    assert.equal(work.signing.messages.length, 1);
    assert.equal(await processSigningEvent({ kind: "signing-decision", id: value.id }, options), true);
    assert.equal(await processSigningEvent({ kind: "signing-decision", id: value.id }, options), true);
    assert.equal(value.signs(), action === "APPROVE" ? 1 : 0);
    assert.equal(emails.sent.length, 2, "one pending message and one final outcome, including on duplicate delivery");
  }
});

test("event mail retries honor durable Retry-After without consuming signing or mail attempts while waiting", async () => {
  const value = await releaseFixture(0), work = workerEventFixture(), emails = emailFixture(value);
  let sends = 0;
  emails.mailer.send = async () => { if (++sends === 1) throw new EmailRejectedError(429, 3600); };
  const options = { store: value.store, events: work.events, tenantId: actor.tenantId,
    sign: (id: string) => value.releases.process(id, signingActor, value.signer),
    view: value.releases.getSubmission.bind(value.releases), notify: emails.worker.process.bind(emails.worker),
    async test() { throw new Error("Not an email-test event."); } };
  const event: WorkerEvent = { kind: "signing-analysis", id: value.id };
  assert.deepEqual(await processSigningEvent(event, options), { retryAfterSeconds: 3600 });
  assert.deepEqual(await processSigningEvent(event, options), { retryAfterSeconds: 3600 });
  assert.equal(sends, 1); assert.equal(value.signs(), 1);
  emails.advance(3600001);
  assert.equal(await processSigningEvent(event, options), true);
  assert.equal(await processSigningEvent(event, options), true);
  assert.equal(sends, 2); assert.equal(value.signs(), 1);
});

test("outcome emails include English metadata, protected downloads, manual approver/comment and truthful automatic approval", async () => {
  for (const mode of ["AUTOMATIC", "MANUAL", "DENIED"] as const) {
    const value = await releaseFixture(0, { automaticSigningMode: mode === "AUTOMATIC" ? "medium" : "manual" });
    const emails = emailFixture(value);
    await emails.worker.process(value.id);
    assert.equal(emails.sent.length, 0, "queued and undecided check-ins do not notify");
    if (mode !== "AUTOMATIC") await value.releases.decide(value.id, { ...approver, displayName: "Alex Approver" }, {
      ...value.decision, action: mode === "DENIED" ? "DENY" : "APPROVE", comment: "Reviewed <script>; dependencies checked.",
    });
    if (mode !== "DENIED") {
      await emails.worker.process(value.id);
      assert.equal(emails.sent.length, 0, "approval alone is not signing completion");
      await value.releases.process(value.id, signingActor, value.signer);
    }
    await Promise.all([emails.worker.process(value.id), emails.worker.process(value.id)]);
    await emails.worker.process(value.id);
    assert.equal(emails.sent.length, 1, "overlapping and repeated jobs cannot send again");
    const message = emails.sent[0]!;
    const manifest = JSON.parse((await value.store.get("manifests", `${value.id}.json`)).toString());
    assert.equal(message.sender, emails.settings.sender);
    assert.equal(message.recipient, "requestor@example.com");
    assert.ok(emails.lookups.every(id => id === actor.objectId), "recorded approver name avoids directory lookup; never send to approver");
    assert.ok(message.text.includes(`Filename: ${manifest.filename}`));
    assert.ok(message.text.includes(`Check-in timestamp (UTC): ${manifest.submittedAt}`));
    if (mode === "AUTOMATIC") {
      assert.match(message.text, /Automatic approval \(no human approver\)/);
      assert.match(message.text, /Approver comment:\nAutomatic approval: no security risk detected\./);
    } else {
      assert.match(message.text, /Approver: Alex Approver/);
      assert.match(message.text, /Approver comment:\nReviewed <script>; dependencies checked\./);
    }
    if (mode === "DENIED") {
      assert.match(message.subject, /Rejected/); assert.doesNotMatch(message.text, /\/signed|Download/);
      assert.equal(value.signs(), 0);
    } else {
      assert.match(message.text, new RegExp(`https://codesigning.example.com/api/submissions/${value.id}/signed`));
      assert.doesNotMatch(message.text, /\?sig=|Write-Output/);
    }
  }
});

test("only audit-confirmed future outcomes notify; incomplete, failed and historical results are excluded", async () => {
  const value = await releaseFixture();
  const emails = emailFixture(value);
  emails.settings.enabled = false;
  await value.releases.process(value.id, signingActor, value.signer);
  await emails.worker.process(value.id);
  assert.equal(emails.lookups.length, 0);
  emails.settings.enabled = true;
  emails.settings.activeFrom = "2099-01-01T00:00:00.000Z";
  await emails.worker.process(value.id);
  assert.equal(emails.sent.length, 0, "enabling notifications cannot backfill signed history");
  assert.equal(await value.releases.notificationOutcome(value.id, actor.tenantId, "2099-01-01T00:00:00.000Z"), undefined);
  await assert.rejects(value.releases.notificationOutcome(value.id, approver.objectId, emails.settings.activeFrom), /mandant/);

  const incomplete = await releaseFixture();
  const pendingMail = emailFixture(incomplete);
  incomplete.store.failReleaseAction = "signing.completed";
  await assert.rejects(incomplete.releases.process(incomplete.id, signingActor, incomplete.signer), /audit unavailable/);
  await pendingMail.worker.process(incomplete.id);
  assert.equal(pendingMail.sent.length, 0, "an artifact without its completion audit must never generate success mail");
  incomplete.store.failReleaseAction = undefined;
  await incomplete.releases.process(incomplete.id, signingActor, incomplete.signer);
  await pendingMail.worker.process(incomplete.id);
  assert.equal(pendingMail.sent.length, 1); assert.equal(incomplete.signs(), 1);

  const denied = await releaseFixture(2);
  const deniedMail = emailFixture(denied);
  denied.store.failReleaseAction = "approval.denied";
  await assert.rejects(denied.releases.decide(denied.id, approver, { ...denied.decision, action: "DENY" }), /audit unavailable/);
  await deniedMail.worker.process(denied.id);
  assert.equal(deniedMail.sent.length, 0, "an unconfirmed denial must not notify");
});

test("mail rejection retries durably after backoff without changing signing; unknown acceptance blocks a blind resend", async () => {
  const value = await releaseFixture();
  await value.releases.process(value.id, signingActor, value.signer);
  const emails = emailFixture(value);
  let calls = 0;
  emails.mailer.send = async message => {
    calls++;
    if (calls === 1) throw new EmailRejectedError(429, 120);
    emails.sent.push(message);
  };
  await assert.rejects(emails.worker.process(value.id), /HTTP 429/);
  await emails.worker.process(value.id);
  assert.equal(calls, 1);
  emails.advance(120001);
  await emails.worker.process(value.id);
  assert.equal(calls, 2);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
  assert.equal(value.signs(), 1);

  const uncertain = await releaseFixture();
  await uncertain.releases.process(uncertain.id, signingActor, uncertain.signer);
  const uncertainMail = emailFixture(uncertain);
  let uncertainCalls = 0;
  uncertainMail.mailer.send = async () => { uncertainCalls++; throw new EmailUncertainError("network timeout after dispatch"); };
  await assert.rejects(uncertainMail.worker.process(uncertain.id), EmailUncertainError);
  uncertainMail.advance(3600000);
  await assert.rejects(uncertainMail.worker.process(uncertain.id), /automatic resend blocked/);
  assert.equal(uncertainCalls, 1);
  assert.equal((await uncertain.releases.getSubmission(uncertain.id, actor)).release.state, "SIGNED");

  const lostReceipt = await releaseFixture();
  await lostReceipt.releases.process(lostReceipt.id, signingActor, lostReceipt.signer);
  const lostMail = emailFixture(lostReceipt);
  const put = lostReceipt.store.putIfAbsent.bind(lostReceipt.store);
  lostReceipt.store.putIfAbsent = async (container, path, bytes) => {
    if (path.endsWith("/accepted.json")) throw new Error("receipt unavailable after Graph acceptance");
    await put(container, path, bytes);
  };
  await assert.rejects(lostMail.worker.process(lostReceipt.id), /receipt unavailable/);
  lostReceipt.store.putIfAbsent = put;
  await assert.rejects(lostMail.worker.process(lostReceipt.id), EmailUncertainError);
  assert.equal(lostMail.sent.length, 1, "acceptance/receipt crash window must not send a duplicate");
});

test("notification recipients must resolve from Entra mail, with no UPN or arbitrary-address fallback", async () => {
  const value = await releaseFixture();
  await value.releases.process(value.id, signingActor, value.signer);
  const emails = emailFixture(value);
  emails.mailer.user = async () => ({ displayName: "User", mail: null });
  await assert.rejects(emails.worker.process(value.id), /no deliverable Entra mail/);
  assert.equal(emails.sent.length, 0);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
  const outcome = await value.releases.notificationOutcome(value.id, actor.tenantId, emails.settings.activeFrom);
  assert.ok(outcome);
  const detached = outcomeEmail({ ...outcome, signatureFormat: "DETACHED" }, emails.settings, "requestor@example.com", "");
  assert.match(detached.text, /Download signature: https:/);
  assert.match(detached.text, /Download original file: https:/);
});

test("notification retries stop after five confirmed rejections; malformed links and mailbox headers are rejected", async () => {
  for (const origin of ["not-a-url", "http://example.com", "https://user:pass@example.com", "https://example.com/path",
    "https://example.com?redirect=elsewhere", "https://example.com/#fragment"]) {
    assert.equal(applicationOriginSchema.safeParse(origin).success, false, origin);
  }
  assert.equal(mailboxSchema.safeParse("user@example.com\r\nBcc: other@example.com").success, false);
  const value = await releaseFixture();
  await value.releases.process(value.id, signingActor, value.signer);
  const emails = emailFixture(value);
  let calls = 0;
  emails.mailer.send = async () => { calls++; throw new EmailRejectedError(403); };
  for (let attempt = 0; attempt < 5; attempt++) {
    await assert.rejects(emails.worker.process(value.id), /HTTP 403/);
    emails.advance(600001);
  }
  await assert.rejects(emails.worker.process(value.id), /retry limit reached/);
  assert.equal(calls, 5);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
});

test("Graph result emails use managed-identity tokens, plain text, one resolved recipient and HTTP 202 acceptance", async () => {
  let tokenUnavailable = false;
  const credential = { async getToken(scope: string | string[]) {
    if (tokenUnavailable) throw new Error("Synthetic credential endpoint unavailable");
    assert.equal(scope, "https://graph.microsoft.com/.default"); return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 };
  } };
  const calls: { url: string; options: RequestInit | undefined }[] = [];
  let status = 202;
  const graph = new GraphOutcomeMailer(credential, async (input, options) => {
    calls.push({ url: String(input), options });
    if (String(input).includes("?$select=")) return Response.json({ id: actor.objectId, displayName: "Requestor", mail: "requestor@example.com" });
    return new Response(null, { status, headers: { "Retry-After": "120" } });
  });
  assert.equal((await graph.user(actor.objectId)).mail, "requestor@example.com");
  const message = { sender: "codesigning@example.com", recipient: "requestor@example.com", subject: "Signed: file.ps1", text: "Approver comment:\n<not html>" };
  await graph.send(message, workerId);
  const sent = calls[1]!;
  assert.equal(sent.url, "https://graph.microsoft.com/v1.0/users/codesigning%40example.com/sendMail");
  assert.equal(sent.options?.redirect, "error");
  const body = JSON.parse(String(sent.options?.body));
  assert.deepEqual(body.message.toRecipients, [{ emailAddress: { address: "requestor@example.com" } }]);
  assert.deepEqual(body.message.body, { contentType: "Text", content: message.text });
  assert.equal(body.message.attachments, undefined);
  assert.equal(new Headers(sent.options?.headers).get("client-request-id"), workerId);
  status = 429;
  await assert.rejects(graph.send(message, workerId), (error: unknown) => error instanceof EmailRejectedError && error.retryAfterSeconds === 120);
  status = 500;
  await assert.rejects(graph.send(message, workerId), EmailUncertainError);
  tokenUnavailable = true;
  await assert.rejects(graph.send(message, workerId), (error: unknown) => error instanceof EmailRejectedError && error.status === null);
});

test("pending approval emails notify once, exclude automatic/unfinished/decided requests and retain independent outcome notifications", async () => {
  for (const failed of [false, true]) {
    const value = await releaseFixture(0, { automaticSigningMode: "manual", failAssessment: failed });
    const emails = emailFixture(value);
    emails.settings.approverAddress = "approvers@example.com";
    await Promise.all([emails.worker.process(value.id), emails.worker.process(value.id)]);
    await emails.worker.process(value.id);
    assert.equal(emails.sent.length, 1);
    assert.equal(emails.sent[0]?.recipient, "approvers@example.com");
    assert.match(emails.sent[0]!.text, /Filename: release\.ps1/);
    assert.match(emails.sent[0]!.text, /Check-in timestamp \(UTC\):/);
    assert.match(emails.sent[0]!.text, /https:\/\/codesigning.example.com\/approvals/);
    assert.equal(emails.lookups.length, 0, "a configured approver mailbox does not need directory resolution");
    await value.releases.decide(value.id, approver, { ...value.decision, action: "DENY",
      ...(failed ? { acknowledgeIncompleteAnalysis: true } : {}) });
    await emails.worker.process(value.id);
    assert.equal(emails.sent.length, 2);
    assert.equal(emails.sent[1]?.recipient, "requestor@example.com");
    assert.match(emails.sent[1]!.subject, /Rejected/);
  }
  const automatic = await releaseFixture(0, { automaticSigningMode: "medium" });
  const emails = emailFixture(automatic);
  emails.settings.approverAddress = "approvers@example.com";
  await emails.worker.process(automatic.id);
  assert.equal(emails.sent.length, 0);
  assert.equal(await automatic.releases.pendingApproval(automatic.id, actor.tenantId), undefined);
  const pending = fixture();
  const upload = await pending.service.checkIn("pending.ps1", Buffer.from("Write-Output 'pending'"), actor, details);
  assert.equal(await new ReleaseService(pending.service, pending.store).pendingApproval(upload.manifest.id, actor.tenantId), undefined);
});

test("email tests report transport acceptance truthfully, expire without sending and never repeat rejected or uncertain tests", async () => {
  for (const result of ["accepted", "rejected", "uncertain", "expired"] as const) {
    const store = new Store();
    let time = Date.now();
    let sends = 0;
    const scheduled: string[] = [];
    const tests = new EmailTests(store, () => new Date(time), { async prepare(kind, id) {
      assert.equal(kind, "email-test");
      assert.equal(store.objects.has(`decisions/email-tests/${id}/request.json`), false);
      return async () => { assert.ok(store.objects.has(`decisions/email-tests/${id}/request.json`)); scheduled.push(id); };
    } });
    const mailer: OutcomeMailer = {
      async user() { throw new Error("A test must not resolve or use a directory recipient."); },
      async send(message, _id, settings) {
        sends++; assert.equal(message.recipient, "test@example.com"); assert.equal(settings?.mode, "exchange");
        if (result === "rejected") throw new EmailRejectedError(403);
        if (result === "uncertain") throw new EmailUncertainError("Synthetic acceptance uncertainty.");
      },
    };
    const request = emailTestRequestSchema.parse({ id: randomUUID(), revision: "test", recipient: "test@example.com",
      settings: { mode: "exchange", sender: "sender@example.com" } });
    assert.equal((await tests.enqueue(request, { ...actor, roles: ["Administrator"] }, undefined, "https://codesigning.example.com", undefined,
      { ready: true, sender: "sender@example.com", verifiedAt: new Date(time).toISOString() })).state, "QUEUED");
    assert.deepEqual(scheduled, [request.id]);
    await assert.rejects(tests.status(request.id, workerId), /Mandant/);
    if (result === "expired") time += 900001;
    const expected = { accepted: "ACCEPTED", rejected: "FAILED", uncertain: "UNCERTAIN", expired: "EXPIRED" }[result];
    assert.equal((await tests.process(request.id, actor.tenantId, mailer)).state, expected);
    assert.equal((await tests.process(request.id, actor.tenantId, mailer)).state, expected);
    assert.equal(sends, result === "expired" ? 0 : 1);
    if (result === "accepted") assert.match((await tests.status(request.id, actor.tenantId)).message, /not proof of delivery/);
  }
});

test("pending mail rechecks a concurrent decision before dispatch and test acceptance survives lease cleanup failure", async () => {
  const value = await releaseFixture(2, { automaticSigningMode: "manual" });
  const emails = emailFixture(value);
  emails.settings.approverAddress = "approvers@example.com";
  let pendingReads = 0;
  const worker = new OutcomeEmailWorker(value.store, { async read() {
    return { revision: "race", groups: { requestor: [], approver: [], auditor: [], emailNotifications: emails.settings }, updatedAt: null };
  } }, {
    notificationOutcome: value.releases.notificationOutcome.bind(value.releases),
    async pendingApproval(id, tenant) {
      if (++pendingReads === 2) await value.releases.decide(value.id, approver, { ...value.decision, action: "DENY" });
      return value.releases.pendingApproval(id, tenant);
    },
  }, emails.mailer, actor.tenantId);
  await worker.process(value.id);
  assert.equal(emails.sent.length, 0, "a decision recorded before dispatch suppresses a stale pending message");
  await worker.process(value.id);
  assert.equal(emails.sent.length, 1); assert.equal(emails.sent[0]?.recipient, "requestor@example.com");

  const store = new Store();
  const acquire = store.tryLease.bind(store);
  store.tryLease = async (container, path) => {
    const lease = await acquire(container, path);
    return lease ? { ...lease, async release() { await lease.release(); throw new Error("Synthetic lease cleanup error."); } } : undefined;
  };
  const tests = new EmailTests(store);
  const request = emailTestRequestSchema.parse({ id: randomUUID(), revision: "test", recipient: "test@example.com",
    settings: { mode: "exchange", sender: "sender@example.com" } });
  await tests.enqueue(request, { ...actor, roles: ["Administrator"] }, undefined, "https://codesigning.example.com", undefined,
    { ready: true, sender: "sender@example.com", verifiedAt: new Date().toISOString() });
  let sends = 0;
  const mailer: OutcomeMailer = { user: emails.mailer.user, async send() { sends++; } };
  assert.equal((await tests.process(request.id, actor.tenantId, mailer)).state, "ACCEPTED");
  assert.equal((await tests.process(request.id, actor.tenantId, mailer)).state, "ACCEPTED");
  assert.equal(sends, 1);
  const path = `decisions/email-tests/${request.id}/delivery/accepted.json`;
  const receipt = JSON.parse(store.objects.get(path)!.toString());
  store.objects.set(path, Buffer.from(JSON.stringify({ ...receipt, outcomeSha256: "0".repeat(64) })));
  await assert.rejects(tests.status(request.id, actor.tenantId), /mismatch/);
});

test("SMTP routing enforces STARTTLS/authentication, pins safe DNS addresses and never logs server credential echoes", async () => {
  const base: EmailSettings = { enabled: true, mode: "smtp", sender: "sender@example.com", activeFrom: "1970-01-01T00:00:00.000Z",
    applicationOrigin: "https://codesigning.example.com", smtp: { host: "smtp.example.com", port: 587, tls: true, authentication: true,
      username: "smtp-user", passwordVersion: "a".repeat(32) } };
  const options: SMTPTransport.Options[] = [];
  let graphCalls = 0;
  let secretReads = 0;
  let failure: object | undefined;
  const graph = new GraphOutcomeMailer({ async getToken() { return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 }; } },
    async () => { graphCalls++; return new Response(null, { status: 202 }); });
  const mailer = new ConfiguredOutcomeMailer(graph, {
    async write() { throw new Error("The signer cannot write SMTP secrets."); },
    async read(version) { secretReads++; assert.equal(version, "a".repeat(32)); return "Synthetic-SMTP-Password"; },
  }, value => {
    options.push(value);
    return {
      async sendMail() {
        if (failure) throw failure;
        return { accepted: ["test@example.com"], rejected: [], pending: [], envelope: { from: "sender@example.com", to: ["test@example.com"] },
          messageId: "synthetic", messageSize: 1, envelopeTime: 1, messageTime: 1, response: "250 accepted" };
      },
      close() {},
    };
  }, async () => [{ address: "10.0.0.25", family: 4 }]);
  const message = { sender: base.sender, recipient: "test@example.com", subject: "SMTP test", text: "Synthetic" };
  await mailer.send(message, workerId, base);
  assert.equal(options[0]?.host, "10.0.0.25");
  assert.equal(options[0]?.requireTLS, true); assert.equal(options[0]?.secure, false); assert.equal(options[0]?.ignoreTLS, false);
  assert.equal(options[0]?.tls?.servername, "smtp.example.com"); assert.equal(options[0]?.tls?.rejectUnauthorized, true);
  assert.equal(graphCalls, 0); assert.equal(secretReads, 1);
  await mailer.send(message, workerId, { ...base, smtp: { host: "smtp.example.com", port: 25, tls: false, authentication: false } });
  assert.equal(options[1]?.ignoreTLS, true); assert.equal(options[1]?.auth, undefined);
  await mailer.send(message, workerId, { ...base, mode: "exchange" });
  assert.equal(graphCalls, 1);
  failure = { responseCode: 535, message: "Synthetic-SMTP-Password" };
  await assert.rejects(mailer.send(message, workerId, base), (error: unknown) =>
    error instanceof EmailRejectedError && !error.message.includes("Synthetic-SMTP-Password"));
  failure = { code: "ECONNECTION", command: "CONN" };
  await assert.rejects(mailer.send(message, workerId, base), EmailUncertainError);
  for (const address of ["127.0.0.1", "0.0.0.0", "169.254.169.254", "168.63.129.16", "::1", "fe80::1", "::ffff:169.254.169.254"]) {
    assert.equal(allowedSmtpAddress(address), false, address);
  }
  const invalid = { ...base, smtp: { ...base.smtp!, tls: false } };
  assert.equal(emailSettingsSchema.safeParse(invalid).success, false);
  assert.equal(emailDraftSchema.safeParse({ mode: "smtp", sender: base.sender, smtp: { ...base.smtp, passwordVersion: undefined } }).success, false);
});

test("real SMTP relay honors explicit plaintext, refuses STARTTLS downgrade and treats disconnect after DATA as uncertain", async () => {
  for (const mode of ["plaintext", "missing-starttls", "lost-acceptance"] as const) {
    const commands: string[] = [];
    const sockets = new Set<Socket>();
    let received = false;
    const server = createServer(socket => {
      sockets.add(socket); socket.on("close", () => sockets.delete(socket)); socket.on("error", error => {
        if (!("code" in error) || !["ECONNRESET", "EPIPE"].includes(String(error.code))) throw error;
      });
      socket.setEncoding("utf8"); socket.write("220 synthetic SMTP\r\n");
      let buffer = ""; let data = false;
      socket.on("data", chunk => {
        buffer += String(chunk);
        let index: number;
        while ((index = buffer.indexOf("\r\n")) !== -1) {
          const line = buffer.slice(0, index); buffer = buffer.slice(index + 2);
          if (data) {
            if (line === ".") {
              received = true; data = false;
              if (mode === "lost-acceptance") socket.destroy();
              else socket.write("250 accepted\r\n");
            }
            continue;
          }
          commands.push(line);
          if (/^EHLO/.test(line)) socket.write(mode === "plaintext" ? "250-synthetic\r\n250 STARTTLS\r\n" : "250 synthetic\r\n");
          else if (/^STARTTLS/.test(line)) socket.write("454 TLS unavailable\r\n");
          else if (/^DATA$/.test(line)) { data = true; socket.write("354 continue\r\n"); }
          else if (/^QUIT$/.test(line)) socket.end("221 bye\r\n");
          else socket.write("250 OK\r\n");
        }
      });
    });
    server.listen(0, "127.0.0.1"); await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    try {
      const mailer = new ConfiguredOutcomeMailer(new GraphOutcomeMailer({ async getToken() { throw new Error("No Graph send."); } }), {
        async write() { throw new Error("No password."); }, async read() { throw new Error("No password."); },
      }, options => nodemailer.createTransport({ ...options, host: "127.0.0.1" }), async () => [{ address: "10.0.0.25", family: 4 }]);
      const settings: EmailSettings = { enabled: true, mode: "smtp", sender: "sender@example.com", activeFrom: "1970-01-01T00:00:00.000Z",
        applicationOrigin: "https://codesigning.example.com",
        smtp: { host: "smtp.example.com", port: address.port, tls: mode === "missing-starttls", authentication: false } };
      const send = mailer.send({ sender: settings.sender, recipient: "test@example.com", subject: "Synthetic relay test", text: "Hello" }, workerId, settings);
      if (mode === "missing-starttls") {
        await assert.rejects(send, EmailRejectedError); assert.equal(received, false, "TLS failure must not downgrade to DATA");
      } else if (mode === "lost-acceptance") {
        await assert.rejects(send, EmailUncertainError); assert.equal(received, true);
      } else {
        await send; assert.equal(received, true);
        assert.ok(commands.every(command => !command.startsWith("STARTTLS")), "TLS off means explicit plaintext even when advertised");
      }
    } finally { for (const socket of sockets) socket.destroy(); await new Promise<void>(resolve => server.close(() => resolve())); }
  }
});

test("signing finishes before mail work, survives mail errors and allows test/approval mail without an active signing certificate", async context => {
  const actions: string[] = [];
  const lines: string[] = [];
  for (const method of ["log", "warn", "error"] as const) context.mock.method(console, method, (line: string) => { lines.push(line); });
  const store = { async listPage(container: Container) {
    return { paths: container === "manifests" ? [`${actor.objectId}.json`, `${workerId}.json`] : [`email-tests/${workerId}/request.json`],
      continuationToken: null };
  } };
  const notify = async (id: string) => {
    actions.push(`notify:${id}`);
    if (id === actor.objectId) throw Object.assign(new Error("Synthetic private mail outage"), {
      statusCode: 403, code: "AuthorizationPermissionMismatch",
    });
  };
  const test = async (id: string) => { actions.push(`test:${id}`); };
  const result = await runSigningCycle({ store, sign: async id => { actions.push(`sign:${id}`); }, notify, test });
  assert.deepEqual(actions, [`sign:${actor.objectId}`, `sign:${workerId}`, `test:${workerId}`, `notify:${actor.objectId}`, `notify:${workerId}`]);
  assert.equal(result.signingFailed, false); assert.equal(result.mailFailed, true);
  const events = lines.map(line => operationalEventSchema.parse(JSON.parse(line)));
  const failure = events.find(event => event.code === "signer.mailFailed");
  assert.equal(failure?.correlationId, actor.objectId); assert.equal(failure?.stage, "email");
  assert.equal(failure?.httpStatus, 403); assert.equal(failure?.failureCode, "AuthorizationPermissionMismatch");
  const summary = events.find(event => event.code === "signer.phaseCompleted" && event.stage === "email");
  assert.equal(summary?.itemCount, 2); assert.equal(summary?.failureCount, 1);
  assert.equal(summary?.severity, "warning");
  assert.doesNotMatch(lines.join("\n"), /Synthetic private mail outage/);
  actions.length = 0;
  await runSigningCycle({ store, notify, test });
  assert.ok(actions.includes(`test:${workerId}`)); assert.ok(actions.includes(`notify:${workerId}`));
  assert.ok(actions.every(action => !action.startsWith("sign:")));
});

test("exact four categories normalize historical labels without changing historical report bytes", () => {
  assert.deepEqual(securityRiskLevels, ["Kein Sicherheitsrisiko erkannt", "Geringes Sicherheitsrisiko erkannt",
    "Mittleres Sicherheitsrisiko erkannt", "Hohes Sicherheitsrisiko erkannt"]);
  legacySecurityRiskLevels.forEach((value, index) => assert.equal(securityRiskSchema.parse(value), securityRiskLevels[index]));
});

test("all five slider positions apply their exact thresholds consistently to the approval queue, decisions and signing", async t => {
  const expected: Record<AutomaticSigningMode, readonly boolean[]> = {
    manual: [false, false, false, false], low: [true, false, false, false],
    medium: [true, true, false, false], high: [true, true, true, false], none: [true, true, true, true],
  };
  for (const mode of automaticSigningModes) {
    for (const [rank, automatic] of expected[mode].entries()) await t.test(`${mode}/${rank}`, async () => {
      const value = await releaseFixture(rank, { automaticSigningMode: mode });
      assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, automatic ? "QUEUED" : "AWAITING_APPROVAL");
      assert.deepEqual((await value.releases.list(approver)).items.map(item => item.id), automatic ? [] : [value.id]);
      await value.releases.process(value.id, signingActor, value.signer);
      if (automatic) {
        const status = await value.releases.getSubmission(value.id, actor);
        assert.equal(status.release.state, "SIGNED");
        assert.equal(status.release.automaticSigningMode, mode);
        assert.equal(status.release.risk, securityRiskLevels[rank]);
        const decision = decisionSchema.parse(JSON.parse((await value.store.get("decisions", `${value.id}/decision.json`)).toString()));
        assert.equal(decision.automaticSigningMode, mode);
        assert.equal((await value.service.listAudit(value.id)).find(event => event.action === "approval.automatic")?.release?.automaticSigningMode, mode);
      } else {
        assert.equal(value.signs(), 0);
        assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
        await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
        await value.releases.process(value.id, signingActor, value.signer);
        assert.equal((await value.releases.getSubmission(value.id, actor)).release.mode, "MANUAL");
      }
      assert.equal(value.signs(), 1);
    });
  }
});

test("no approval still excludes failed scanners, failed AI and incomplete large-file analysis", async () => {
  for (const options of [{ failStatic: true }, { failSecrets: true }, { failAssessment: true },
    { failAssessment: true, code: "Write-Output 'test'\n".repeat(2000) }]) {
    const value = await releaseFixture(0, { ...options, automaticSigningMode: "none" });
    assert.notEqual((await value.releases.getSubmission(value.id, actor)).release.state, "QUEUED");
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 0);
    assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
  }
});

test("automatic decisions bind one policy snapshot and remain valid after a stricter slider setting", async () => {
  const value = await releaseFixture(3);
  let reads = 0;
  const policies: AccessPolicyReader = { async read() {
    reads++;
    return { revision: String(reads), groups: { requestor: [], approver: [], auditor: [],
      automaticSigningMode: reads === 1 ? "none" : "manual" }, updatedAt: null };
  } };
  const releases = new ReleaseService(value.service, value.store, undefined, policies);
  await releases.process(value.id, signingActor, value.signer);
  assert.equal(reads, 1, "eligibility and provenance use the same snapshot");
  const before = new Map([...value.store.objects].map(([key, bytes]) => [key, Buffer.from(bytes)]));
  await releases.process(value.id, signingActor, value.signer);
  const status = await releases.getSubmission(value.id, actor);
  assert.equal(status.release.state, "SIGNED");
  assert.equal(status.release.automaticSigningMode, "none");
  assert.equal(value.signs(), 1);
  for (const [key, bytes] of before) assert.deepEqual(value.store.objects.get(key), bytes);
  const decision = decisionSchema.parse(JSON.parse((await value.store.get("decisions", `${value.id}/decision.json`)).toString()));
  const legacy = { ...decision };
  delete legacy.automaticSigningMode;
  assert.throws(() => decisionSchema.parse(legacy), "high-risk automatic decisions require their authorizing mode");
  legacy.risk = securityRiskLevels[1];
  assert.doesNotThrow(() => decisionSchema.parse(legacy));
  legacy.risk = securityRiskLevels[0];
  assert.doesNotThrow(() => decisionSchema.parse(legacy));
  legacy.risk = securityRiskLevels[2];
  assert.throws(() => decisionSchema.parse(legacy));
});

test("deployment probe signs only synthetic bytes and verifies its isolated storage writes", async () => {
  const value = await releaseFixture();
  const before = [...value.store.objects.entries()].map(([key, bytes]) => [key, Buffer.from(bytes)] as const);
  const report = await probeSigning(value.store, value.signer, signingActor.objectId);
  assert.equal(report.codeExecuted, false); assert.equal(report.blobWriteReadVerified, true);
  assert.equal(value.signs(), 1);
  for (const [key, bytes] of before) assert.deepEqual(value.store.objects.get(key), bytes);
  const created = [...value.store.objects.keys()].filter(key => !before.some(([old]) => old === key));
  assert.equal(created.length, 3);
  assert.ok(created.every(key => /^(signed|decisions|audit)\/deployment-probes\//.test(key)));
  assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
});

test("combined assessment uses AI classification for PSSA severity but retains syntax and secret floors", async () => {
  for (const [severity, expected] of [["Warning", 0], ["Error", 0], ["ParseError", 2], ["Information", 0]] as const) {
    const value = fixture();
    value.analyzer.analyze = async () => ({ engineVersion: PSSA_VERSION, powerShellVersion: "7.4",
      findings: [{ ruleName: "TestRule", severity, message: "Synthetic", line: 1, column: 1, suppressed: false }] });
    const upload = await value.service.checkIn("rating.ps1", Buffer.from("Write-Output 'test'"), actor, details);
    await value.worker.process({ id: upload.manifest.id, receipt: "r", text: upload.manifest.id, attempts: 1 });
    const status = await value.service.getSubmission(upload.manifest.id, actor);
    assert.ok("securityRating" in status && status.securityRating);
    assert.equal(status.securityRating.policyVersion, RATING_POLICY_VERSION);
    assert.equal(status.securityRating.risk, securityRiskLevels[expected]);
    assert.equal(status.workflow?.securityRating, "complete");
  }
  const value = fixture();
  value.secretScanner.analyze = async () => ({ engineVersion: GITLEAKS_VERSION, findings: [
    { ruleId: "test-secret", startLine: 1, endLine: 1, startColumn: 1, endColumn: 10 },
  ] });
  const upload = await value.service.checkIn("secret.ps1", Buffer.from("Write-Output 'test'"), actor, details);
  await value.worker.process({ id: upload.manifest.id, receipt: "r", text: upload.manifest.id, attempts: 1 });
  const status = await value.service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityRating" in status && status.securityRating?.risk === securityRiskLevels[3]);
});

test("AI-classified Write-Host style warning allows automatic audited signing with policy v2", async () => {
  const value = await releaseFixture(0, { code: "Write-Host 'test'", findings: [
    { ruleName: "PSAvoidUsingWriteHost", severity: "Warning", message: "Use Write-Output",
      line: 1, column: 1, suppressed: false },
  ] });
  assert.equal(value.assessmentInputs[0]?.pssa.result?.findings[0]?.ruleName, "PSAvoidUsingWriteHost");
  await value.releases.process(value.id, signingActor, value.signer);
  const status = await value.releases.getSubmission(value.id, actor);
  assert.equal(status.release.state, "SIGNED");
  assert.equal(status.release.mode, "AUTOMATIC");
  assert.equal(value.signs(), 1);
  const decision = JSON.parse((await value.store.get("decisions", `${value.id}/decision.json`)).toString("utf8"));
  assert.equal(decision.policyVersion, "security-rating-v2");
  assert.equal(decision.evidenceSha256, status.release.evidenceSha256);
});

test("low-risk automatic signing preserves the rating and report and records a truthful automatic audit decision", async () => {
  const value = await releaseFixture(1);
  const report = await value.store.get("reports", assessmentReportPath(value.id));
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "QUEUED");
  assert.deepEqual((await value.releases.list(approver)).items, []);
  await value.releases.process(value.id, signingActor, value.signer);
  await value.releases.process(value.id, signingActor, value.signer);
  const status = await value.releases.getSubmission(value.id, actor);
  assert.equal(status.release.state, "SIGNED");
  assert.equal(status.release.mode, "AUTOMATIC");
  assert.equal(status.release.risk, securityRiskLevels[1]);
  assert.equal(value.signs(), 1);
  assert.deepEqual(await value.store.get("reports", assessmentReportPath(value.id)), report);
  const events = (await value.service.listAudit(value.id)).filter(event => event.action === "approval.automatic");
  assert.equal(events.length, 1);
  assert.equal(events[0]?.release?.comment, "Automatische Freigabe: geringes Sicherheitsrisiko erkannt.");
  assert.equal(events[0]?.actor.objectId, signingActor.objectId);
});

test("disabled automatic signing queues no-risk and low-risk submissions for an Approver and still permits manual signing", async () => {
  const policies: AccessPolicyReader = { async read() {
    return { revision: "manual", groups: { requestor: [], approver: [], auditor: [], automaticSigningEnabled: false }, updatedAt: null };
  } };
  for (const rank of [0, 1]) {
    const value = await releaseFixture(rank);
    const releases = new ReleaseService(value.service, value.store, undefined, policies);
    const status = await releases.getSubmission(value.id, approver);
    assert.equal(status.release.state, "AWAITING_APPROVAL");
    assert.equal(status.workflow?.approval, "active");
    assert.deepEqual((await releases.list(approver)).items.map(item => item.id), [value.id]);
    await releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 0);
    assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
    await releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
    await releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 1);
    const signed = await releases.getSubmission(value.id, actor);
    assert.equal(signed.release.state, "SIGNED");
    assert.equal(signed.release.mode, "MANUAL");
    assert.equal(signed.release.downloadAvailable, true);
    assert.ok(!(await value.service.listAudit(value.id)).some(event => event.action === "approval.automatic"));
  }
});

test("signing reads current settings for undecided submissions, preserves decisions and never auto-approves medium or high risks", async () => {
  let enabled = false;
  const policies: AccessPolicyReader = { async read() {
    return { revision: String(enabled), groups: { requestor: [], approver: [], auditor: [], automaticSigningEnabled: enabled }, updatedAt: null };
  } };
  const value = await releaseFixture(1);
  const releases = new ReleaseService(value.service, value.store, undefined, policies);
  assert.equal((await releases.getSubmission(value.id, actor)).release.state, "AWAITING_APPROVAL");
  enabled = true;
  assert.equal((await releases.getSubmission(value.id, actor)).release.state, "QUEUED");
  await releases.process(value.id, signingActor, value.signer);
  enabled = false;
  await releases.process(value.id, signingActor, value.signer);
  assert.equal((await releases.getSubmission(value.id, actor)).release.mode, "AUTOMATIC");
  assert.equal(value.signs(), 1);
  enabled = true;
  for (const rank of [2, 3]) {
    const risky = await releaseFixture(rank);
    const service = new ReleaseService(risky.service, risky.store, undefined, policies);
    await service.process(risky.id, signingActor, risky.signer);
    assert.equal((await service.getSubmission(risky.id, approver)).release.state, "AWAITING_APPROVAL");
    assert.equal(risky.signs(), 0);
  }
});

test("unverifiable signing settings block automatic decisions while legacy settings keep existing behavior", async () => {
  const value = await releaseFixture();
  let snapshot: PolicySnapshot = { revision: "missing", groups: { requestor: [], approver: [], auditor: [] },
    updatedAt: null, warning: "Configuration missing" };
  let unavailable = false;
  const policies: AccessPolicyReader = { async read() {
    if (unavailable) throw new PolicyUnavailableError("Synthetic configuration outage");
    return snapshot;
  } };
  const releases = new ReleaseService(value.service, value.store, undefined, policies);
  await assert.rejects(releases.getSubmission(value.id, actor), PolicyUnavailableError);
  await assert.rejects(releases.process(value.id, signingActor, value.signer), PolicyUnavailableError);
  unavailable = true;
  await assert.rejects(releases.process(value.id, signingActor, value.signer), PolicyUnavailableError);
  assert.equal(value.signs(), 0);
  assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
  unavailable = false;
  snapshot = { ...snapshot, revision: "legacy", warning: null };
  await releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 1);
  assert.equal((await releases.getSubmission(value.id, actor)).release.mode, "AUTOMATIC");
});

test("AI-classified security warning requires approval even when suppressed", async () => {
  const value = await releaseFixture(2, { findings: [
    { ruleName: "TestSecurityRule", severity: "Warning", message: "Synthetic security warning",
      line: 1, column: 1, suppressed: true },
  ] });
  assert.equal(value.assessmentInputs[0]?.pssa.result?.findings[0]?.suppressed, true);
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 0);
  assert.equal((await value.releases.getSubmission(value.id, approver)).release.state, "AWAITING_APPROVAL");
});

test("historical v1/v2/v3 reports retain policy v1 floors, evidence hashes and manual decisions", async () => {
  for (const engineVersion of ["scanner-review-v1", "scanner-review-v2", "scanner-review-v3"]) {
    const value = await releaseFixture(0, { engineVersion, automaticSigningEnabled: false, code: "Write-Host 'test'", findings: [
      { ruleName: "PSAvoidUsingWriteHost", severity: "Warning", message: "Use Write-Output",
        line: 1, column: 1, suppressed: false },
    ] });
    const before = [...value.store.objects.entries()].map(([key, bytes]) => [key, Buffer.from(bytes)] as const);
    const view = await value.releases.getSubmission(value.id, approver);
    assert.ok("securityRating" in view && view.securityRating);
    assert.equal(view.securityRating.policyVersion, "security-rating-v1");
    assert.equal(view.release.risk, securityRiskLevels[1]);
    assert.equal(view.release.state, "AWAITING_APPROVAL");
    const reports = await Promise.all(["psscriptanalyzer.json", "gitleaks.json", "security-assessment.json"]
      .map(path => value.store.get("reports", `${value.id}/${path}`)));
    assert.equal(view.release.evidenceSha256, digest(Buffer.from(JSON.stringify({
      policyVersion: "security-rating-v1", sourceSha256: view.release.sourceSha256,
      reports: reports.map(digest), risk: securityRiskLevels[1],
    }))));
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 0);
    await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
    const decision = JSON.parse((await value.store.get("decisions", `${value.id}/decision.json`)).toString("utf8"));
    assert.equal(decision.policyVersion, "security-rating-v1");
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
    for (const [key, bytes] of before) assert.deepEqual(value.store.objects.get(key), bytes);
  }
});

test("decision from another policy is rejected even with matching risk and evidence hash", async () => {
  const value = await releaseFixture(1);
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  const path = `decisions/${value.id}/decision.json`;
  const decision = JSON.parse(value.store.objects.get(path)!.toString("utf8"));
  decision.policyVersion = "security-rating-v1";
  value.store.objects.set(path, Buffer.from(JSON.stringify(decision)));
  await assert.rejects(value.releases.getSubmission(value.id, actor), ReleaseConflictError);
  await assert.rejects(value.releases.process(value.id, signingActor, value.signer), ReleaseConflictError);
  assert.equal(value.signs(), 0);
});

test("aborted analyses remain manually approvable only with an explicit, audited warning acknowledgement", async () => {
  for (const [options, stages, risk] of [
    [{ failAssessment: true }, ["securityAssessment"], undefined],
    [{ failStatic: true }, ["staticAnalysis"], securityRiskLevels[1]],
    [{ failSecrets: true }, ["secretScan"], securityRiskLevels[1]],
  ] as const) {
    const value = await releaseFixture(1, options);
    const pending = (await value.releases.getSubmission(value.id, approver)).release;
    assert.equal(pending.state, "AWAITING_APPROVAL");
    assert.deepEqual(pending.incompleteAnalysis, stages);
    assert.equal(pending.risk, risk);
    assert.ok(pending.evidenceSha256);
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 0, "aborted analyses are never approved automatically");
    await assert.rejects(value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" }),
      (error: unknown) => error instanceof ReleaseConflictError && /ausdrueckliche Bestaetigung/.test(error.message));
    assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false);
    const approved = await value.releases.decide(value.id, approver,
      { ...value.decision, action: "APPROVE", acknowledgeIncompleteAnalysis: true });
    assert.equal(approved.release.state, "QUEUED");
    const decision = JSON.parse(value.store.objects.get(`decisions/${value.id}/decision.json`)!.toString("utf8"));
    assert.deepEqual(decision.incompleteAnalysis, stages);
    assert.equal(decision.risk, risk);
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
    assert.equal(value.signs(), 1);
  }
  const denied = await releaseFixture(1, { failAssessment: true });
  assert.equal((await denied.releases.decide(denied.id, approver, { ...denied.decision, action: "DENY" })).release.state, "DENIED");
});

test("no-risk scripts are automatically signed once; only original requestor downloads audited artifact", async () => {
  const value = await releaseFixture();
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "QUEUED");
  await value.releases.process(value.id, signingActor, value.signer);
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 1);
  const status = await value.releases.getSubmission(value.id, actor);
  assert.equal(status.release.state, "SIGNED"); assert.equal(status.release.mode, "AUTOMATIC");
  assert.equal(status.release.downloadAvailable, true);
  assert.equal(status.workflow?.approval, "complete"); assert.equal(status.workflow?.signing, "complete");
  assert.equal((await value.releases.getSubmission(value.id, approver)).release.downloadAvailable, false);
  await assert.rejects(value.releases.download(value.id, approver), /urspruenglichen Requestor/);
  await assert.rejects(value.releases.download(value.id, { ...actor, objectId: approver.objectId }), /Kein Zugriff/);
  const download = await value.releases.download(value.id, actor);
  assert.equal(download.filename, "release.signed.ps1"); assert.equal(digest(download.bytes), status.release.signedSha256);
  await value.releases.download(value.id, actor);
  const events = await value.service.listAudit(value.id);
  for (const action of ["approval.automatic", "signing.completed", "artifact.downloaded"]) assert.equal(events.filter(event => event.action === action).length, 1);
  assert.equal(events.find(event => event.action === "signing.completed")?.actor.objectId, signingActor.objectId);
});

test("medium and high risk require manual approval with scanner/AI-bound evidence before signing", async () => {
  for (const rank of [2, 3]) {
    const value = await releaseFixture(rank);
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 0);
    assert.equal((await value.releases.getSubmission(value.id, approver)).release.state, "AWAITING_APPROVAL");
    await assert.rejects(value.releases.decide(value.id, actor, { ...value.decision, action: "APPROVE" }), /Approver/);
    await assert.rejects(value.releases.decide(value.id, approver, { ...value.decision, evidenceSha256: "f".repeat(64), action: "APPROVE" }), ReleaseConflictError);
    await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal(value.signs(), 1);
    assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
    assert.equal((await value.service.listAudit(value.id)).find(event => event.action === "approval.approved")?.actor.objectId, approver.objectId);
  }
});

test("deny is permanent, audited and never signable or downloadable; racing decisions have one winner", async () => {
  const denied = await releaseFixture(2);
  await denied.releases.decide(denied.id, approver, { ...denied.decision, action: "DENY" });
  await denied.releases.process(denied.id, signingActor, denied.signer);
  assert.equal(denied.signs(), 0);
  assert.equal((await denied.releases.getSubmission(denied.id, actor)).release.state, "DENIED");
  await assert.rejects(denied.releases.download(denied.id, actor), ReleaseConflictError);
  await assert.rejects(denied.releases.decide(denied.id, approver, { ...denied.decision, action: "APPROVE" }), ReleaseConflictError);
  assert.ok((await denied.service.listAudit(denied.id)).some(event => event.action === "approval.denied"));
  const denial = (await denied.service.listAudit(denied.id)).find(event => event.action === "approval.denied");
  assert.equal(denial?.release?.decision, "DENY"); assert.equal(denial?.release?.comment, denied.decision.comment);
  const race = await releaseFixture(1);
  const results = await Promise.allSettled(["APPROVE", "DENY"].map(action =>
    race.releases.decide(race.id, approver, { ...race.decision, action: action as "APPROVE" | "DENY" })));
  assert.equal(results.filter(result => result.status === "fulfilled").length, 1);
  assert.equal((await race.service.listAudit(race.id)).filter(event => ["approval.approved", "approval.denied"].includes(event.action)).length, 1);
});

test("audit failure blocks signing; identical approval retry repairs completion without changing decision", async () => {
  const value = await releaseFixture(1);
  value.store.failReleaseAction = "approval.approved";
  await assert.rejects(value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" }), /audit unavailable/);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "UNCERTAIN");
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 0);
  const saved = await value.store.get("decisions", `${value.id}/decision.json`);
  value.store.failReleaseAction = undefined;
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  assert.deepEqual(await value.store.get("decisions", `${value.id}/decision.json`), saved);
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 1);
});

test("signing completion audit failure resumes verified existing artifact, never re-signs or releases early", async () => {
  const value = await releaseFixture();
  value.store.failReleaseAction = "signing.completed";
  await assert.rejects(value.releases.process(value.id, signingActor, value.signer), /audit unavailable/);
  await assert.rejects(value.releases.download(value.id, actor), ReleaseConflictError);
  value.store.failReleaseAction = undefined;
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal(value.signs(), 1);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
  value.store.objects.set(`signed/${value.id}/script.ps1`, Buffer.from("tampered"));
  await assert.rejects(value.releases.download(value.id, actor), /entspricht nicht dem Audit/);
});

test("pending or unconfirmed analyses never authorize release; changed evidence invalidates approval", async () => {
  const pending = fixture();
  const upload = await pending.service.checkIn("pending.ps1", Buffer.from("Write-Output 'test'"), actor, details);
  const releases = new ReleaseService(pending.service, pending.store);
  const value = await releaseFixture(1);
  assert.equal((await releases.getSubmission(upload.manifest.id, actor)).release.state, "AWAITING_ANALYSIS");
  await releases.process(upload.manifest.id, signingActor, value.signer);
  assert.equal(value.signs(), 0);
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  value.store.objects.set(`reports/${value.id}/psscriptanalyzer.json`, Buffer.from("{}"));
  await assert.rejects(value.releases.process(value.id, signingActor, value.signer));
  assert.equal(value.signs(), 0);
});

test("lost signer lease fences artifact publication and a later run safely recovers", async () => {
  const value = await releaseFixture();
  value.store.failRenewAfter = value.store.renewals + 3;
  await assert.rejects(value.releases.process(value.id, signingActor, value.signer), /lease lost/);
  assert.equal(value.store.objects.has(`signed/${value.id}/script.ps1`), false);
  await assert.rejects(value.releases.download(value.id, actor), ReleaseConflictError);
  value.store.failRenewAfter = undefined;
  await value.releases.process(value.id, signingActor, value.signer);
  assert.equal((await value.releases.getSubmission(value.id, actor)).release.state, "SIGNED");
  assert.equal(value.store.leased.size, 0);
});

test("historical v1/v6 AI report retry preserves raw bytes, German narrative and original prompt without reanalysis", async () => {
  for (const version of ["scanner-review-v1", "scanner-review-v6"]) {
    const value = fixture();
    value.store.failAssessmentAudit = true;
    const upload = await value.service.checkIn("historical.ps1", Buffer.from("Write-Output 'test'"), actor, details);
    const request = { id: upload.manifest.id, receipt: "r", text: upload.manifest.id, attempts: 1 };
    await assert.rejects(value.worker.process(request));
    const path = `reports/${assessmentReportPath(upload.manifest.id)}`;
    const historical = JSON.parse(value.store.objects.get(path)!.toString());
    historical.engineVersion = version; historical.assessment.risk = legacySecurityRiskLevels[0];
    historical.disclaimer = "Statische KI-Bewertung, kein Ausfuehrungs- oder Penetrationstest und keine Sicherheitsgarantie.";
    historical.assessment.codeDescription = "Historische deutsche Beschreibung.";
    const raw = Buffer.from(JSON.stringify(historical));
    value.store.objects.set(path, raw);
    value.store.failAssessmentAudit = false;
    await value.worker.process(request);
    assert.deepEqual(value.store.objects.get(path), raw);
    assert.equal(value.assessmentInputs.length, 1, "an existing report must not be reanalysed or translated");
    const status = await value.service.getSubmission(upload.manifest.id, actor);
    assert.ok("securityAssessment" in status && status.securityAssessment?.state === "COMPLETED"
      && status.securityAssessment.report?.engine === "AzureAIFoundry");
    assert.equal(status.securityAssessment.report.engineVersion, version);
    assert.equal(status.securityAssessment.report.assessment?.risk, securityRiskLevels[0]);
    assert.equal(status.securityAssessment.report.assessment?.codeDescription, "Historische deutsche Beschreibung.");
  }
});
const message = (id: string): AnalysisMessage => ({ id, text: id, receipt: "receipt", attempts: 1 });

test("time-stamp URL is bound at check-in; a failed time stamp still releases the signed file with an audited warning", async () => {
  const url = "http://timestamp.example.test/tsa";
  const value = await releaseFixture(0, { timestampUrl: url });
  assert.equal(JSON.parse(value.store.objects.get(`manifests/${value.id}.json`)!.toString()).checkIn.timestampUrl, url);
  value.control.timestamp = { status: "FAILED", authority: url, error: "Zeitstempelserver antwortete mit HTTP 503." };
  await value.releases.process(value.id, signingActor, value.signer);
  const view = await value.releases.getSubmission(value.id, actor);
  assert.equal(view.release.state, "SIGNED");
  assert.equal(view.release.downloadAvailable, true, "the signed file stays available");
  assert.deepEqual(view.release.timestamp, value.control.timestamp);
  const events = await value.service.listAudit(value.id);
  assert.deepEqual(events.find(event => event.action === "signing.completed")?.release?.timestamp, value.control.timestamp);
  const trail = approvalAuditView({ events });
  const completed = trail.entries.find(entry => entry.action === "Signierung abgeschlossen")!;
  assert.equal(completed.kind, "warning");
  assert.ok(completed.details.some(detail => /^Warnung: Zeitstempel fehlgeschlagen \(Zeitstempelserver antwortete mit HTTP 503\.\)/.test(detail)));
  assert.ok(auditAnalysisView(view).fields.some(([label, text]) => label === "Zeitstempel" && text.startsWith("Warnung")));

  const plain = await releaseFixture();
  await plain.releases.process(plain.id, signingActor, plain.signer);
  const unstamped = await plain.releases.getSubmission(plain.id, actor);
  assert.equal(unstamped.release.timestamp, undefined, "without a configured URL no time stamp is requested");
  assert.equal(JSON.parse(plain.store.objects.get(`manifests/${plain.id}.json`)!.toString()).checkIn.timestampUrl, undefined);
});

test("group-linked certificate is bound at check-in, enforced at approval and ends signing once when unusable", async () => {
  const binding = { groupId: workerId, certificateName: "Team A", certificateId: vaultCertificateName("Team A"), expiresAt: "2099-01-01T00:00:00.000Z" };
  const value = await releaseFixture(2, { binding });
  assert.deepEqual(JSON.parse(value.store.objects.get(`manifests/${value.id}.json`)!.toString()).checkIn.certificate, binding);
  assert.equal((await value.releases.getSubmission(value.id, approver)).release.state, "AWAITING_APPROVAL");
  value.control.certificateExpired = true;
  await assert.rejects(value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" }),
    /abgelaufen\. Approval und Signierung abgebrochen/);
  assert.equal(value.store.objects.has(`decisions/${value.id}/decision.json`), false, "no decision is stored");
  value.control.certificateExpired = false;
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  value.control.signerRejects = true;
  await value.releases.process(value.id, signingActor, value.signer);
  await value.releases.process(value.id, signingActor, value.signer);
  assert.deepEqual(value.selected, [binding.certificateId], "the bound certificate is requested and a rejection is not retried");
  assert.equal(value.signs(), 0);
  const failed = await value.releases.getSubmission(value.id, actor);
  assert.equal(failed.release.state, "FAILED");
  assert.match(failed.release.message ?? "", /verknuepfte Zertifikat ist am 1\.1\.2026 abgelaufen/);
});

test("check-in stores nothing when the linked certificate is expired", async () => {
  const value = fixture();
  value.service.certificateBindings = { async resolve() { throw new CertificateBindingError("Zertifikat abgelaufen. Check-in und Signierung abgebrochen."); } };
  const before = value.store.objects.size;
  await assert.rejects(value.service.checkIn("blocked.ps1", Buffer.from("Write-Output 'x'"), actor, details), /Check-in und Signierung abgebrochen/);
  assert.equal(value.store.objects.size, before);
});

test("auditor list includes pending analysis, all owners, approved and denied check-ins; approver list only pending approvals", async () => {
  const value = await releaseFixture(2);
  const pending = await value.service.checkIn("pending.ps1", Buffer.from("Write-Output 'pending'"), actor, details);
  const other = await value.service.checkIn("other.py", Buffer.from("pass"), { ...actor, objectId: workerId }, details);
  await value.service.checkIn("foreign.py", Buffer.from("pass"), { ...actor, tenantId: workerId }, details);
  const before = new Map([...value.store.objects].map(([key, bytes]) => [key, Buffer.from(bytes)]));
  const initial = await value.releases.list(auditor, undefined, "all");
  assert.equal(initial.items.length, 3);
  assert.equal(initial.items.find(item => item.id === pending.manifest.id)?.release.state, "AWAITING_ANALYSIS");
  assert.equal(initial.items.find(item => item.id === other.manifest.id)?.filename, "other.py");
  for (const item of initial.items) assert.match(item.submittedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.deepEqual((await value.releases.list(approver)).items.map(item => item.id), [value.id], "approvers only see decisions they can take");
  assert.deepEqual(value.store.objects, before, "listing must remain read-only");
  await value.releases.decide(value.id, approver, { ...value.decision, action: "APPROVE" });
  assert.equal((await value.releases.list(auditor, undefined, "all")).items.find(item => item.id === value.id)?.release.decision, "APPROVE");
  assert.deepEqual((await value.releases.list(approver)).items, [], "decided check-ins leave the approver list");
  await value.releases.process(value.id, signingActor, value.signer);
  await value.worker.process(message(pending.manifest.id));
  assert.deepEqual((await value.releases.list(approver)).items.map(item => item.id), [pending.manifest.id]);
  const view = await value.releases.getSubmission(pending.manifest.id, approver);
  await value.releases.decide(pending.manifest.id, approver, {
    action: "DENY", sourceSha256: view.release.sourceSha256, evidenceSha256: view.release.evidenceSha256!,
    comment: "Synthetischer Test: abgelehnt.",
  });
  const final = await value.releases.list(auditor, undefined, "all");
  assert.equal(final.items.find(item => item.id === value.id)?.release.state, "SIGNED");
  assert.equal(final.items.find(item => item.id === pending.manifest.id)?.release.state, "DENIED");
  await assert.rejects(value.releases.list(actor), /Rolle Approver/);
  await assert.rejects(value.releases.list(approver, undefined, "all"), /Rolle Audit.Reader/);
  await assert.rejects(value.releases.list(auditor), /Rolle Approver/);
});

test("auditor search finds check-ins by file name or audit GUID", async () => {
  const value = await releaseFixture();
  const other = await value.service.checkIn("Deploy-Tools.py", Buffer.from("pass"), actor, details);
  assert.deepEqual((await value.releases.list(auditor, undefined, "all", "  deploy ")).items.map(item => item.id), [other.manifest.id]);
  assert.deepEqual((await value.releases.list(auditor, undefined, "all", value.id)).items.map(item => item.id), [value.id]);
  assert.deepEqual((await value.releases.list(auditor, undefined, "all", "nicht-vorhanden")).items, []);
  assert.equal((await value.releases.list(auditor, undefined, "all")).items.length, 2);
  await assert.rejects(value.releases.list(approver, undefined, "all", "deploy"), /Rolle Audit.Reader/);
});

test("auditor list retains automatic approvals and paginates across tenant-filtered pages", async () => {
  const value = await releaseFixture();
  await value.releases.process(value.id, signingActor, value.signer);
  assert.deepEqual(value.selected, [undefined], "without a group link the longest-validity selection is used");
  const foreign = await value.service.checkIn("foreign.py", Buffer.from("pass"), { ...actor, tenantId: workerId }, details);
  value.store.listPage = async (container, prefix, limit, continuationToken) => {
    assert.equal(container, "manifests"); assert.equal(prefix, ""); assert.equal(limit, 25);
    return continuationToken === "next"
      ? { paths: [`${value.id}.json`], continuationToken: null }
      : { paths: [`${foreign.manifest.id}.json`], continuationToken: "next" };
  };
  const first = await value.releases.list(auditor, undefined, "all");
  assert.deepEqual(first, { items: [], continuationToken: "next" });
  const second = await value.releases.list(auditor, first.continuationToken!, "all");
  assert.equal(second.items.length, 1);
  assert.equal(second.items[0]?.release.mode, "AUTOMATIC");
  assert.equal(second.items[0]?.release.state, "SIGNED");
});

test("approver list skips storage pages without pending approvals instead of reporting an empty page", async () => {
  const value = await releaseFixture(2);
  const decided = await releaseFixture();
  await decided.releases.process(decided.id, signingActor, decided.signer);
  for (const [key, bytes] of decided.store.objects) value.store.objects.set(key, bytes);
  const pages: (string | undefined)[] = [];
  value.store.listPage = async (_container, _prefix, _limit, continuationToken) => {
    pages.push(continuationToken);
    return continuationToken === "next"
      ? { paths: [`${value.id}.json`], continuationToken: "last" }
      : continuationToken === "last" ? { paths: [], continuationToken: null }
      : { paths: [`${decided.id}.json`], continuationToken: "next" };
  };
  const result = await value.releases.list(approver);
  assert.deepEqual(result.items.map(item => item.id), [value.id]);
  assert.equal(result.continuationToken, "last");
  assert.deepEqual(pages, [undefined, "next"]);
});

test("approver list rejects malformed manifest bindings instead of returning a partial successful list", async () => {
  const value = await releaseFixture();
  const path = `manifests/${value.id}.json`;
  const manifest = JSON.parse(value.store.objects.get(path)!.toString());
  manifest.id = workerId;
  value.store.objects.set(path, Buffer.from(JSON.stringify(manifest)));
  await assert.rejects(value.releases.list(approver), /Manifest-GUID/);
});

test("production APIs enforce approver decisions, scoped audit, requester-only download and original same-origin protection", async () => {
  const value = await releaseFixture(2);
  let identity: CloudActor = approver;
  const config = readCloudConfig({
    ENTRA_TENANT_ID: actor.tenantId, ENTRA_CLIENT_ID: workerId, AZURE_SUBSCRIPTION_ID: actor.tenantId,
    AZURE_RESOURCE_GROUP: "RD-CodeSigning", AZURE_STORAGE_ACCOUNT: "teststorage",
    ENTRA_REQUESTOR_GROUP_ID: "44444444-4444-4444-8444-444444444444",
    ENTRA_APPROVER_GROUP_ID: "55555555-5555-4555-8555-555555555555",
    ENTRA_AUDITOR_GROUP_ID: "66666666-6666-4666-8666-666666666666",
    FOUNDRY_ENDPOINT: "https://test-only.openai.azure.com", FOUNDRY_DEPLOYMENT: "code-review",
    SIGNING_ENABLED: "true", KEY_VAULT_URI: "https://kv-test.vault.azure.net/",
  });
  const runtime = { config, service: value.service, releases: value.releases, platformAuthentication: false,
    authenticator: { async authenticate() { return identity; } },
    groups: { async getRoles() { return identity.roles; }, async isReady() { return true; } } };
  const server = createApp({ cloud: runtime }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address(); assert.ok(address && typeof address !== "string");
  const url = `http://127.0.0.1:${address.port}`;
  const input = JSON.stringify({ ...value.decision, action: "APPROVE" });
  const principal = Buffer.from(JSON.stringify({ auth_typ: "aad", claims: [
    { typ: "http://schemas.microsoft.com/identity/claims/tenantid", val: approver.tenantId },
    { typ: "http://schemas.microsoft.com/identity/claims/objectidentifier", val: approver.objectId },
  ] })).toString("base64");
  const post = () => fetch(`${url}/api/approvals/${value.id}`, { method: "POST", headers: { "content-type": "application/json" }, body: input });
  try {
    runtime.platformAuthentication = true;
    const page = await fetch(`${url}/approvals`, { headers: { "x-ms-client-principal": principal } });
    runtime.platformAuthentication = false;
    const html = await page.text();
    assert.match(html, /<section id="approval-console" data-mode="approval"><h2>Ausstehende Freigaben<\/h2>/);
    assert.match(html, /approval-results/); assert.match(html, /approval-approve/); assert.match(html, /approval-deny/);
    assert.ok(html.indexOf('id="approval-comment"') < html.indexOf('id="approval-results"'));
    assert.ok(html.indexOf('id="approval-approve"') < html.indexOf('id="approval-results"'));
    assert.ok(html.indexOf('id="approval-deny"') < html.indexOf('id="approval-results"'));
    assert.match(html, /id="approval-audit"[^>]*hidden/);
    assert.match(html, /id="approval-audit-events" class="audit-timeline"/);
    assert.match(html, /<summary>Technische Audit-Daten \(JSON\)<\/summary><pre id="approval-audit-raw"><\/pre>/);
    assert.match(html, /<label for="approval-selection">Check-in auswaehlen \(Datum, Dateiname und Freigabestatus\)<\/label>/);
    assert.match(html, /<select id="approval-selection" disabled>/);
    assert.doesNotMatch(html, /id="approval-list"/);
    assert.doesNotMatch(html, /speichert Originaldatei und Angaben dauerhaft|<aside role="note">/);
    assert.match(html, /<dialog id="approval-warning"[\s\S]*?<button id="approval-warning-cancel" type="button">Abbrechen<\/button>[\s\S]*?<button id="approval-warning-continue" type="button">Trotzdem freigeben und signieren<\/button>[\s\S]*?<\/dialog>/);
    const pending = await fetch(`${url}/api/approvals`);
    assert.equal(pending.status, 200); assert.equal((await pending.json()).items[0].release.state, "AWAITING_APPROVAL");
    const submission = await (await fetch(`${url}/api/submissions/${value.id}`)).json();
    for (const stage of ["staticAnalysis", "secretScan", "securityAssessment"]) assert.equal(submission[stage].state, "COMPLETED");
    assert.equal((await fetch(`${url}/api/approvals/${value.id}/audit`)).status, 200);
    assert.equal((await fetch(`${url}/api/audit?submissionId=${value.id}`)).status, 403);
    assert.equal((await fetch(`${url}/api/audit/submissions`)).status, 403);
    identity = auditor;
    const all = await fetch(`${url}/api/audit/submissions`);
    assert.equal(all.status, 200);
    assert.ok((await all.json()).items.some((item: { id: string }) => item.id === value.id));
    assert.equal((await fetch(`${url}/api/approvals/${value.id}/audit`)).status, 200);
    assert.equal((await fetch(`${url}/api/approvals`)).status, 403);
    assert.equal((await post()).status, 403);
    runtime.platformAuthentication = true;
    const auditPage = await (await fetch(`${url}/audit`, { headers: { "x-ms-client-principal": principal } })).text();
    runtime.platformAuthentication = false;
    assert.match(auditPage, /<section id="approval-console" data-mode="audit"><h2>Alle Check-ins und Freigaben<\/h2>/);
    assert.match(auditPage, /id="approval-audit-events"/);
    assert.doesNotMatch(auditPage, /id="approval-approve"|id="approval-deny"|id="approval-comment"|id="approval-warning"/);
    assert.match(auditPage, /<form id="approval-search" role="search"/);
    assert.ok(auditPage.indexOf('id="approval-search"') < auditPage.indexOf('id="approval-selection"'), "search precedes the selection");
    assert.ok(auditPage.indexOf('id="approval-audit"') < auditPage.indexOf('id="approval-results"'), "audit trail precedes detailed results");
    assert.match(auditPage, /<h3 id="approval-audit-title">Audit-Trail<\/h3>/);
    assert.doesNotMatch(auditPage, /Einreichungs-GUID|id="auditor-results"/);
    assert.doesNotMatch(auditPage, /<aside|Analyseerfolg/, "the auditor page has no info box");
    assert.ok(auditPage.indexOf('id="approval-results"') < auditPage.indexOf('id="approval-audit-raw"'), "technical JSON is last");
    identity = actor;
    assert.equal((await post()).status, 403);
    assert.equal((await fetch(`${url}/api/approvals/${value.id}/audit`)).status, 403);
    identity = approver;
    runtime.platformAuthentication = true;
    const cookiePost = (safe: boolean) => fetch(`${url}/api/approvals/${value.id}`, { method: "POST", body: input,
      headers: { "content-type": "application/json", "x-ms-client-principal": principal,
        ...(safe ? { origin: url, "sec-fetch-site": "same-origin" } : {}) } });
    assert.equal((await cookiePost(false)).status, 403);
    assert.equal((await cookiePost(true)).status, 200);
    runtime.platformAuthentication = false;
    await value.releases.process(value.id, signingActor, value.signer);
    assert.equal((await fetch(`${url}/api/submissions/${value.id}/signed`)).status, 403);
    identity = { ...actor, objectId: approver.objectId };
    assert.equal((await fetch(`${url}/api/submissions/${value.id}/signed`)).status, 403);
    identity = actor;
    const download = await fetch(`${url}/api/submissions/${value.id}/signed`);
    assert.equal(download.status, 200);
    assert.equal(download.headers.get("content-type"), "application/octet-stream");
    assert.match(download.headers.get("content-disposition")!, /^attachment; filename="?release\.signed\.ps1"?$/);
    assert.equal(download.headers.get("cache-control"), "no-store");
    assert.equal(digest(Buffer.from(await download.arrayBuffer())), (await value.releases.getSubmission(value.id, actor)).release.signedSha256);
  } finally { await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
});

test("PowerShell check-in durably requests but does not run analysis in the upload request", async () => {
  const { service, store, inputs } = fixture();
  const uploaded = await service.checkIn("hello.PS1", Buffer.from("Write-Host 'test'\r\n"), actor, details);
  assert.equal(uploaded.staticAnalysis?.state, "PENDING");
  assert.equal(uploaded.analysisStarted, false);
  assert.equal(uploaded.workflow.staticAnalysis, "pending");
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(uploaded.manifest.id)}`));
  assert.deepEqual(inputs, []);
  const events = await service.listAudit(uploaded.manifest.id);
  assert.ok(events.some(event => event.action === "staticAnalysis.requested" && event.analysis?.engineVersion === PSSA_VERSION));
  const other = await service.checkIn("hello.py", Buffer.from("pass"), actor, details);
  assert.equal(other.staticAnalysis?.state, "PENDING");
  assert.equal(other.manifest.staticAnalysis, "Semgrep");
  const disabled = new CloudService(store, service.analyzer, "", 24000);
  assert.equal((await disabled.checkIn("legacy.ps1", Buffer.from("Write-Host 'test'"), actor, details)).staticAnalysis, undefined);
});

test("queued worker binds original hash, records version/findings/audit and tolerates repeated delivery", async () => {
  const { service, store, queue, inputs, worker } = fixture();
  const original = Buffer.from("\ufeffWrite-Host 'test'\r\n");
  const upload = await service.checkIn("hello.ps1", original, actor, details);
  await worker.run();
  assert.deepEqual(inputs, [original]);
  assert.equal(queue.completed.length, 1);
  assert.ok(!store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("staticAnalysis" in status && status.staticAnalysis?.state === "COMPLETED");
  assert.ok("workflow" in status && status.workflow?.staticAnalysis === "complete");
  assert.equal(status.signingAllowed, false);
  const report = JSON.parse((await store.get("reports", staticReportPath(upload.manifest.id))).toString());
  assert.equal(report.sha256, upload.manifest.sha256);
  assert.equal(report.result.findings[0].ruleName, "PSAvoidUsingWriteHost");
  assert.equal(report.workerPrincipalId, workerId);
  const audit = await service.listAudit(upload.manifest.id);
  assert.deepEqual(audit.filter(event => event.action.startsWith("staticAnalysis.")).map(event => event.action),
    ["staticAnalysis.requested", "staticAnalysis.started", "staticAnalysis.completed"]);
  assert.equal(audit.find(event => event.action === "staticAnalysis.completed")?.analysis?.findingCount, 1);
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 1, "duplicate delivery must not rerun the analyzer");
});

test("tampered report bytes cannot satisfy the completion audit or promote a successful stage", async () => {
  const { service, store, worker } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  const path = staticReportPath(upload.manifest.id);
  const report = JSON.parse((await store.get("reports", path)).toString());
  report.result.findings[0].message = "Tampered finding";
  store.objects.set(`reports/${path}`, Buffer.from(JSON.stringify(report)));
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("staticAnalysis" in status && status.staticAnalysis?.state === "UNCERTAIN");
  assert.ok("workflow" in status && status.workflow?.staticAnalysis === "uncertain");
  assert.equal(status.signingAllowed, false);
  report.sha256 = "0".repeat(64);
  store.objects.set(`reports/${path}`, Buffer.from(JSON.stringify(report)));
  await assert.rejects(service.getSubmission(upload.manifest.id, actor), /passt nicht zum Original/);
});

test("queue outage leaves the durable outbox and recovers on the next worker execution", async () => {
  const { service, store, queue, worker, inputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  queue.failSend = true;
  await assert.rejects(worker.run(), /queue unavailable/);
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  assert.equal(inputs.length, 0);
  queue.failSend = false;
  await worker.run();
  assert.equal(inputs.length, 1);
});

test("hash mismatch prevents scanning and records failure without promoting signing or invalid uploads", async () => {
  const { service, store, worker, inputs, secretInputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.objects.set(`uploads/${upload.manifest.id}/original`, Buffer.from("changed"));
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 0);
  assert.equal(secretInputs.length, 0);
  const report = JSON.parse((await store.get("reports", staticReportPath(upload.manifest.id))).toString());
  assert.equal(report.status, "FAILED");
  assert.match(report.error, /Originalhash/);
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.equal(status.status, "UNCERTAIN");
  assert.equal(status.signingAllowed, false);
});

test("report-without-final-audit stays uncertain and retries publish audit without rescanning", async () => {
  const { service, store, worker, inputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.failCompletionAudit = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /audit unavailable/);
  const uncertain = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("staticAnalysis" in uncertain && uncertain.staticAnalysis?.state === "UNCERTAIN");
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  store.failCompletionAudit = false;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 1);
  const completed = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("staticAnalysis" in completed && completed.staticAnalysis?.state === "COMPLETED");
});

test("analyzer exceptions produce failed reports and audits, never successful stages or signing", async () => {
  const { service, store, worker, analyzer, secretInputs } = fixture();
  analyzer.analyze = async () => { throw new Error("PSScriptAnalyzer timeout"); };
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("staticAnalysis" in status && status.staticAnalysis?.state === "FAILED");
  assert.ok("workflow" in status && status.workflow?.staticAnalysis === "error");
  assert.equal(status.signingAllowed, false);
  assert.ok(!store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  assert.match((await service.listAudit(upload.manifest.id)).find(event => event.action === "staticAnalysis.failed")?.analysis?.error ?? "", /timeout/);
  assert.equal(secretInputs.length, 1, "a technical PSSA failure must not prevent a valid source from being secret-scanned");
  assert.ok("secretScan" in status && status.secretScan?.state === "COMPLETED");
});

test("Gitleaks starts after the persisted PSSA completion and keeps the static workflow active", async () => {
  const { service, store, worker, secretScanner, secretInputs } = fixture();
  const source = Buffer.from("Write-Host 'test'\n");
  const upload = await service.checkIn("hello.ps1", source, actor, details);
  const analyze = secretScanner.analyze.bind(secretScanner);
  secretScanner.analyze = async value => {
    assert.ok(store.objects.has(`reports/${staticReportPath(upload.manifest.id)}`));
    const audit = await service.listAudit(upload.manifest.id);
    assert.ok(audit.some(event => event.action === "staticAnalysis.completed"));
    assert.ok(audit.some(event => event.action === "secretScan.started"));
    const status = await service.getSubmission(upload.manifest.id, actor);
    assert.ok("staticAnalysis" in status && status.staticAnalysis?.state === "COMPLETED");
    assert.ok("secretScan" in status && status.secretScan?.state === "RUNNING");
    assert.ok("workflow" in status && status.workflow?.staticAnalysis === "active");
    return analyze(value);
  };
  await worker.process(message(upload.manifest.id));
  assert.deepEqual(secretInputs, [source]);
  const report = JSON.parse((await store.get("reports", secretReportPath(upload.manifest.id))).toString());
  assert.equal(report.sha256, upload.manifest.sha256);
  assert.equal(report.engineVersion, GITLEAKS_VERSION);
  assert.equal(report.workerPrincipalId, workerId);
  const events = await service.listAudit(upload.manifest.id);
  assert.deepEqual(events.filter(event => event.action.startsWith("secretScan.")).map(event => event.action),
    ["secretScan.started", "secretScan.completed"]);
  const completed = events.find(event => event.action === "secretScan.completed");
  assert.equal(completed?.analysis?.findingCount, 0);
  assert.equal(completed?.analysis?.reportSha256,
    createHash("sha256").update(await store.get("reports", secretReportPath(upload.manifest.id))).digest("hex"));
});

test("secret findings and technical scan failures are distinct and never permit signing", async () => {
  const { service, store, worker, secretScanner } = fixture();
  secretScanner.analyze = async () => ({ engineVersion: GITLEAKS_VERSION,
    findings: [{ ruleId: "generic-api-key", startLine: 1, endLine: 1, startColumn: 1, endColumn: 20 }] });
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("secretScan" in status && status.secretScan?.state === "COMPLETED");
  assert.equal(status.signingAllowed, false);
  assert.equal((await service.listAudit(upload.manifest.id)).find(event => event.action === "secretScan.completed")?.analysis?.findingCount, 1);
  secretScanner.analyze = async () => { throw new Error("Gitleaks unavailable"); };
  const next = await service.checkIn("next.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(next.manifest.id));
  const failed = await service.getSubmission(next.manifest.id, actor);
  assert.ok("secretScan" in failed && failed.secretScan?.state === "FAILED");
  assert.ok("workflow" in failed && failed.workflow?.staticAnalysis === "error");
  assert.equal(failed.signingAllowed, false);
  assert.match(JSON.parse((await store.get("reports", secretReportPath(next.manifest.id))).toString()).error, /unavailable/);
});

test("secret report/audit write failures resume without rerunning PSSA or claiming a complete pipeline", async () => {
  const { service, store, worker, inputs, secretInputs, queue } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.failSecretReport = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /secret report unavailable/);
  assert.equal(inputs.length, 1);
  assert.equal(secretInputs.length, 1);
  assert.equal(queue.completed.length, 0);
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  store.failSecretReport = false;
  store.failSecretCompletionAudit = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /secret audit unavailable/);
  assert.equal(inputs.length, 1);
  assert.equal(secretInputs.length, 2);
  const uncertain = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("secretScan" in uncertain && uncertain.secretScan?.state === "UNCERTAIN");
  assert.ok("workflow" in uncertain && uncertain.workflow?.staticAnalysis === "uncertain");
  store.failSecretCompletionAudit = false;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 1);
  assert.equal(secretInputs.length, 2);
  assert.equal(queue.completed.length, 1);
  const path = secretReportPath(upload.manifest.id);
  const report = JSON.parse((await store.get("reports", path)).toString());
  report.result.findings.push({ ruleId: "generic-api-key", startLine: 1, endLine: 1, startColumn: 1, endColumn: 5 });
  store.objects.set(`reports/${path}`, Buffer.from(JSON.stringify(report)));
  const tampered = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("secretScan" in tampered && tampered.secretScan?.state === "UNCERTAIN");
});

test("legacy PSSA-only pending requests remain compatible and do not add a retrospective secret scan", async () => {
  const { service, store, worker, secretInputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  for (const path of [`manifests/${upload.manifest.id}.json`, `reports/${pendingAnalysisPath(upload.manifest.id)}`]) {
    const value = JSON.parse(store.objects.get(path)!.toString());
    delete value.secretScan;
    delete value.securityAssessment;
    store.objects.set(path, Buffer.from(JSON.stringify(value)));
  }
  await worker.process(message(upload.manifest.id));
  assert.equal(secretInputs.length, 0);
  assert.ok(!store.objects.has(`reports/${secretReportPath(upload.manifest.id)}`));
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok(!("secretScan" in status));
});

test("AI assessment runs only after both confirmed scanner reports and binds model, prompt, source and scanner hashes", async () => {
  const { service, store, worker, assessor, assessmentInputs } = fixture();
  const original = Buffer.from("Write-Host 'test'\r\n");
  const upload = await service.checkIn("hello.ps1", original, actor, details);
  const assess = assessor.assess.bind(assessor);
  assessor.assess = async value => {
    const audit = await service.listAudit(upload.manifest.id);
    assert.ok(audit.some(event => event.action === "staticAnalysis.completed"));
    assert.ok(audit.some(event => event.action === "secretScan.completed"));
    assert.ok(audit.some(event => event.action === "securityAssessment.started"));
    const running = await service.getSubmission(upload.manifest.id, actor);
    assert.ok("securityAssessment" in running && running.securityAssessment?.state === "RUNNING");
    assert.ok("workflow" in running && running.workflow?.securityAssessment === "active");
    assert.equal(value.code, "Write-Host 'test'\r\n");
    assert.equal(value.pssa.result?.findings[0]?.ruleName, "PSAvoidUsingWriteHost");
    assert.equal(value.secrets.engine, "Gitleaks");
    return assess(value);
  };
  await worker.process(message(upload.manifest.id));
  assert.equal(assessmentInputs.length, 1);
  const report = JSON.parse((await store.get("reports", assessmentReportPath(upload.manifest.id))).toString());
  assert.equal(report.sha256, upload.manifest.sha256);
  assert.equal(report.deployment, "code-review");
  assert.equal(report.model, "test-model-version");
  assert.equal(report.engineVersion, ASSESSMENT_PROMPT_VERSION);
  assert.equal(report.disclaimer, "Static AI assessment, not an execution or penetration test and not a security guarantee.");
  assert.equal(report.assessment.risk, "Kein Sicherheitsrisiko erkannt");
  assert.equal(report.assessment.codeDescription, "Gibt einen Text aus.");
  assert.deepEqual(report.missingScanners, []);
  for (const [scanner, path] of [["PSScriptAnalyzer", staticReportPath(upload.manifest.id)],
    ["Gitleaks", secretReportPath(upload.manifest.id)]] as const) {
    assert.equal(report.inputs[scanner].reportBlobName, path);
    assert.equal(report.inputs[scanner].reportSha256, createHash("sha256").update(await store.get("reports", path)).digest("hex"));
  }
  const audit = await service.listAudit(upload.manifest.id);
  const completed = audit.find(event => event.action === "securityAssessment.completed");
  assert.ok(completed?.analysis?.engine === "AzureAIFoundry");
  assert.equal(completed.analysis.risk, report.assessment.risk);
  assert.equal(completed.analysis.reportSha256,
    createHash("sha256").update(await store.get("reports", assessmentReportPath(upload.manifest.id))).digest("hex"));
  const result = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityAssessment" in result && result.securityAssessment?.state === "COMPLETED");
  assert.ok("workflow" in result && result.workflow?.securityAssessment === "complete");
  assert.equal(result.signingAllowed, false);
  await worker.process(message(upload.manifest.id));
  assert.equal(assessmentInputs.length, 1);
});

test("auditor can read another requestor's complete analysis through the protected APIs but cannot submit or gain write rights", async () => {
  const { service, store, worker } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  let identity: CloudActor = { ...actor, objectId: workerId, roles: ["Audit.Reader"] };
  const config = readCloudConfig({
    ENTRA_TENANT_ID: actor.tenantId, ENTRA_CLIENT_ID: workerId, AZURE_SUBSCRIPTION_ID: actor.tenantId,
    AZURE_RESOURCE_GROUP: "RD-CodeSigning", AZURE_STORAGE_ACCOUNT: "teststorage",
    ENTRA_REQUESTOR_GROUP_ID: "44444444-4444-4444-8444-444444444444",
    ENTRA_APPROVER_GROUP_ID: "55555555-5555-4555-8555-555555555555",
    ENTRA_AUDITOR_GROUP_ID: "66666666-6666-4666-8666-666666666666",
    FOUNDRY_ENDPOINT: "https://test-only.openai.azure.com", FOUNDRY_DEPLOYMENT: "code-review",
  });
  const server = createApp({ cloud: {
    config, service, platformAuthentication: true,
    authenticator: { async authenticate() { return identity; } },
    groups: { async getRoles() { return identity.roles; }, async isReady() { return true; } },
  } }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const url = `http://127.0.0.1:${address.port}`;
  const headers = { authorization: "Bearer test", "x-ms-client-principal": Buffer.from(JSON.stringify({ auth_typ: "aad", claims: [
    { typ: "http://schemas.microsoft.com/identity/claims/tenantid", val: actor.tenantId },
    { typ: "http://schemas.microsoft.com/identity/claims/objectidentifier", val: workerId },
  ] })).toString("base64") };
  try {
    const page = await fetch(`${url}/audit`, { headers });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /id="approval-console" data-mode="audit"/);
    assert.match(html, /id="approval-search-input"/);
    assert.doesNotMatch(html, /id="(?:submit|file)"/);
    const response = await fetch(`${url}/api/submissions/${upload.manifest.id}`, { headers });
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.staticAnalysis.state, "COMPLETED");
    assert.equal(data.secretScan.state, "COMPLETED");
    assert.equal(data.securityAssessment.state, "COMPLETED");
    assert.equal(data.securityAssessment.report.assessment.codeDescription, "Gibt einen Text aus.");
    assert.ok(auditAnalysisView(data).cards.every(card => card.state === "COMPLETED"));
    assert.equal((await fetch(`${url}/api/audit?submissionId=${upload.manifest.id}`, { headers })).status, 200);
    const count = store.objects.size;
    assert.equal((await fetch(`${url}/api/check-ins`, { method: "POST", headers })).status, 403);
    assert.equal(store.objects.size, count);
    for (const roles of [["Submitter"], ["Administrator"], []] as const) {
      identity = { ...identity, roles: [...roles] };
      assert.equal((await fetch(`${url}/audit`, { headers })).status, 403);
      assert.equal((await fetch(`${url}/api/submissions/${upload.manifest.id}`, { headers })).status, 403);
      assert.equal((await fetch(`${url}/api/audit?submissionId=${upload.manifest.id}`, { headers })).status, 403);
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("AI still considers technically failed scanners but cannot return a no-risk rating", async () => {
  const { service, worker, assessor, analyzer, secretScanner, assessmentInputs } = fixture();
  analyzer.analyze = async () => { throw new Error("Synthetic PSSA failure"); };
  secretScanner.analyze = async () => { throw new Error("Synthetic Gitleaks failure"); };
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  assert.equal(assessmentInputs.length, 1);
  assert.equal(assessmentInputs[0]?.pssa.status, "FAILED");
  assert.equal(assessmentInputs[0]?.secrets.status, "FAILED");
  const status = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityAssessment" in status && status.securityAssessment?.state === "COMPLETED");
  assert.ok(status.securityAssessment.report?.engine === "AzureAIFoundry");
  assert.deepEqual(status.securityAssessment.report.missingScanners, ["PSScriptAnalyzer", "Gitleaks"]);
  assert.equal(status.securityAssessment.report.assessment?.risk, "Geringes Sicherheitsrisiko erkannt");
  const assess = assessor.assess.bind(assessor);
  assessor.assess = async value => {
    const result = await assess(value);
    result.assessment.risk = "Kein Sicherheitsrisiko erkannt";
    return result;
  };
  const invalid = await service.checkIn("invalid.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(invalid.manifest.id));
  const failed = await service.getSubmission(invalid.manifest.id, actor);
  assert.ok("securityAssessment" in failed && failed.securityAssessment?.state === "FAILED");
  assert.ok("workflow" in failed && failed.workflow?.securityAssessment === "error");
  assert.equal(failed.signingAllowed, false);
});

test("AI failures are audited without a fabricated safe rating, output leakage or signing permission", async () => {
  const { service, store, worker, assessor } = fixture();
  assessor.assess = async () => { throw new Error("synthetic-provider-output-that-must-not-leak"); };
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  const report = JSON.parse((await store.get("reports", assessmentReportPath(upload.manifest.id))).toString());
  assert.equal(report.status, "FAILED");
  assert.equal(report.assessment, undefined);
  assert.ok(!JSON.stringify(report).includes("synthetic-provider-output"));
  assert.ok((await service.listAudit(upload.manifest.id)).some(event => event.action === "securityAssessment.failed"));
  assert.ok(!store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  assert.equal(report.signingAllowed, false);
});

test("safe Foundry failure reasons remain bound to the persisted report and audit", async () => {
  for (const error of [new FoundryError("http", 429), new FoundryError("truncated"), new FoundryError("timeout")]) {
    const { service, store, worker, assessor } = fixture();
    assessor.assess = async () => { throw error; };
    const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
    await worker.process(message(upload.manifest.id));
    const bytes = await store.get("reports", assessmentReportPath(upload.manifest.id));
    const report = JSON.parse(bytes.toString());
    assert.equal(report.status, "FAILED");
    assert.equal(report.error, `${error.message} Keine Risikofreigabe.`);
    assert.equal(report.assessment, undefined);
    const failure = (await service.listAudit(upload.manifest.id)).find(event => event.action === "securityAssessment.failed");
    assert.equal(failure?.analysis?.error, report.error);
    assert.equal(failure?.analysis?.reportSha256, createHash("sha256").update(bytes).digest("hex"));
    await worker.process(message(upload.manifest.id));
    assert.deepEqual(await store.get("reports", assessmentReportPath(upload.manifest.id)), bytes);
  }
});

test("assessment correction metadata is persisted in hash-bound reports without rewriting historical failures", async () => {
  const { service, store, worker, assessor } = fixture();
  const assess = assessor.assess.bind(assessor);
  assessor.assess = async value => ({ ...await assess(value),
    modelAttempts: 2 as const, correctedValidationFailure: "excerpt_mismatch" as const });
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(upload.manifest.id));
  const bytes = await store.get("reports", assessmentReportPath(upload.manifest.id));
  const report = JSON.parse(bytes.toString());
  assert.equal(report.status, "COMPLETED");
  assert.equal(report.modelAttempts, 2);
  assert.equal(report.correctedValidationFailure, "excerpt_mismatch");
  for (const engineVersion of ["scanner-review-v1", "scanner-review-v2", "scanner-review-v3", "scanner-review-v7"]) {
    const historical = { ...report, engineVersion };
    delete historical.modelAttempts;
    delete historical.correctedValidationFailure;
    assert.equal(assessmentReportSchema.safeParse(historical).success, true);
  }
  assert.equal(assessmentReportSchema.safeParse({ ...report, modelAttempts: 3 }).success, false);
  assert.equal(assessmentReportSchema.safeParse({ ...report, modelAttempts: 1 }).success, false);
  const event = (await service.listAudit(upload.manifest.id)).find(event => event.action === "securityAssessment.completed");
  assert.equal(event?.analysis?.reportSha256, createHash("sha256").update(bytes).digest("hex"));
  assessor.assess = async () => { throw new AssessmentValidationError("excerpt_mismatch", 2); };
  const failed = await service.checkIn("failed.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  await worker.process(message(failed.manifest.id));
  const failedBytes = await store.get("reports", assessmentReportPath(failed.manifest.id));
  const failedReport = JSON.parse(failedBytes.toString());
  assert.equal(failedReport.status, "FAILED");
  assert.equal(failedReport.modelAttempts, 2);
  assert.match(failedReport.error, /excerpt_mismatch/);
  assert.equal(failedReport.assessment, undefined);
  await worker.process(message(failed.manifest.id));
  assert.deepEqual(await store.get("reports", assessmentReportPath(failed.manifest.id)), failedBytes);
});

test("AI storage/audit failures resume without rescanning; missing or changed evidence stays uncertain", async () => {
  const { service, store, worker, inputs, secretInputs, assessmentInputs, queue } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.failAssessmentReport = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /assessment report unavailable/);
  assert.equal(queue.completed.length, 0);
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  store.failAssessmentReport = false;
  store.failAssessmentAudit = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /assessment audit unavailable/);
  const uncertain = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityAssessment" in uncertain && uncertain.securityAssessment?.state === "UNCERTAIN");
  store.failAssessmentAudit = false;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 1);
  assert.equal(secretInputs.length, 1);
  assert.equal(assessmentInputs.length, 2, "only an unpublished model response may need a repeated request");
  assert.equal(queue.completed.length, 1);
  const path = secretReportPath(upload.manifest.id);
  const changed = JSON.parse((await store.get("reports", path)).toString());
  changed.result.findings.push({ ruleId: "generic-api-key", startLine: 1, endLine: 1, startColumn: 1, endColumn: 2 });
  store.objects.set(`reports/${path}`, Buffer.from(JSON.stringify(changed)));
  const tampered = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityAssessment" in tampered && tampered.securityAssessment?.state === "UNCERTAIN");
  const aiPath = assessmentReportPath(upload.manifest.id);
  const ai = JSON.parse((await store.get("reports", aiPath)).toString());
  ai.assessment.codeDescription = "Tampered";
  store.objects.set(`reports/${aiPath}`, Buffer.from(JSON.stringify(ai)));
  assert.ok("securityAssessment" in (await service.getSubmission(upload.manifest.id, actor)));
  const aiTampered = await service.getSubmission(upload.manifest.id, actor);
  assert.ok("securityAssessment" in aiTampered && aiTampered.securityAssessment?.state === "UNCERTAIN");
});

test("legacy two-scanner requests remain compatible without a retrospective AI assessment", async () => {
  const { service, store, worker, assessmentInputs, secretInputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  for (const path of [`manifests/${upload.manifest.id}.json`, `reports/${pendingAnalysisPath(upload.manifest.id)}`]) {
    const value = JSON.parse(store.objects.get(path)!.toString());
    delete value.securityAssessment;
    store.objects.set(path, Buffer.from(JSON.stringify(value)));
  }
  await worker.process(message(upload.manifest.id));
  assert.equal(secretInputs.length, 1);
  assert.equal(assessmentInputs.length, 0);
  assert.ok(!("securityAssessment" in (await service.getSubmission(upload.manifest.id, actor))));
});

test("lost lease during AI evaluation fences final writes and preserves the durable request", async () => {
  const { service, store, worker, assessor, inputs, secretInputs, assessmentInputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  const assess = assessor.assess.bind(assessor);
  assessor.assess = async value => {
    const result = await assess(value);
    store.failRenewAfter = store.renewals;
    return result;
  };
  await assert.rejects(worker.process(message(upload.manifest.id)), /lease lost/);
  assert.ok(!store.objects.has(`reports/${assessmentReportPath(upload.manifest.id)}`));
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  assert.ok(!(await service.listAudit(upload.manifest.id)).some(event => event.action === "securityAssessment.completed"));
  store.failRenewAfter = undefined;
  assessor.assess = assess;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 1);
  assert.equal(secretInputs.length, 1);
  assert.equal(assessmentInputs.length, 2);
});

test("tampered scanner evidence or changed original prevents the AI call", async () => {
  for (const tamper of ["scanner", "original"]) {
    const { service, store, worker, secretScanner, assessmentInputs } = fixture();
    const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
    const scan = secretScanner.analyze.bind(secretScanner);
    secretScanner.analyze = async value => {
      const result = await scan(value);
      if (tamper === "original") {
        store.objects.set(`uploads/${upload.manifest.id}/original`, Buffer.from("changed source"));
      } else {
        const path = staticReportPath(upload.manifest.id);
        const report = JSON.parse((await store.get("reports", path)).toString());
        report.result.findings[0].message = "Changed evidence";
        store.objects.set(`reports/${path}`, Buffer.from(JSON.stringify(report)));
      }
      return result;
    };
    if (tamper === "scanner") {
      await assert.rejects(worker.process(message(upload.manifest.id)), /Scanner-Abschlussnachweis/);
      assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
    } else {
      await worker.process(message(upload.manifest.id));
      const status = await service.getSubmission(upload.manifest.id, actor);
      assert.ok("securityAssessment" in status && status.securityAssessment?.state === "UNCERTAIN");
    }
    assert.equal(assessmentInputs.length, 0);
  }
});

test("Gitleaks report parsing discards raw snippets and rejects unredacted or truncated findings", () => {
  const secret = "synthetic-value-must-not-appear";
  const finding = { RuleID: "generic-api-key", Secret: "REDACTED", Match: secret,
    Description: secret, Fingerprint: secret, StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 30 };
  const result = parseGitleaksReport(Buffer.from(JSON.stringify([finding])), true);
  assert.ok(!JSON.stringify(result).includes(secret));
  assert.deepEqual(Object.keys(result.findings[0]!).sort(), ["endColumn", "endLine", "ruleId", "startColumn", "startLine"]);
  assert.throws(() => parseGitleaksReport(Buffer.from(JSON.stringify([{ ...finding, Secret: secret }])), true),
    error => error instanceof Error && /nicht redigiert/.test(error.message) && !error.message.includes(secret));
  assert.throws(() => parseGitleaksReport(Buffer.from(JSON.stringify(Array.from({ length: 1001 }, () => finding))), true), /Befundlimit/);
  assert.throws(() => parseGitleaksReport(Buffer.from("[]"), true), /widersprechen/);
  assert.throws(() => parseGitleaksReport(Buffer.from(JSON.stringify([finding])), false), /widersprechen/);
});

test("unconfirmed and failed uploads are never scanned; old orphan requests fail explicitly", async () => {
  const { service, store, queue, worker, analyzer, inputs, secretScanner, assessor } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  const stored = [...store.objects.entries()].find(([key, value]) => key.startsWith(`audit/${upload.manifest.id}/`)
    && JSON.parse(value.toString()).action === "submission.stored");
  assert.ok(stored);
  store.objects.delete(stored[0]);
  await assert.rejects(worker.process(message(upload.manifest.id)), /Upload noch nicht bestaetigt/);
  assert.equal(inputs.length, 0);
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  const request = JSON.parse((await store.get("reports", pendingAnalysisPath(upload.manifest.id))).toString());
  const later = new AnalysisWorker(store, queue, analyzer, workerId, () => Date.parse(request.requestedAt) + 3600001, secretScanner, assessor);
  await later.process(message(upload.manifest.id));
  assert.equal(inputs.length, 0);
  assert.equal(JSON.parse((await store.get("reports", staticReportPath(upload.manifest.id))).toString()).status, "FAILED");

  const failed = await service.checkIn("failed.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  const event = [...store.objects.entries()].find(([key, value]) => key.startsWith(`audit/${failed.manifest.id}/`)
    && JSON.parse(value.toString()).action === "submission.stored");
  assert.ok(event);
  store.objects.set(event[0], Buffer.from(JSON.stringify({ ...JSON.parse(event[1].toString()), action: "submission.failed" })));
  await worker.process(message(failed.manifest.id));
  assert.equal(inputs.length, 0);
  assert.match(JSON.parse((await store.get("reports", staticReportPath(failed.manifest.id))).toString()).error, /nicht sicher abgeschlossen/);
});

test("lost leases fence final writes and leave durable work for a later execution", async () => {
  const { service, store, worker, inputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.failRenewAfter = 1;
  await assert.rejects(worker.process(message(upload.manifest.id)), /lease lost/);
  assert.equal(inputs.length, 1);
  assert.ok(!store.objects.has(`reports/${staticReportPath(upload.manifest.id)}`));
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  assert.ok(!(await service.listAudit(upload.manifest.id)).some(event => event.action === "staticAnalysis.completed"));
  store.failRenewAfter = undefined;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 2);
  assert.ok(!store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
});

test("report write failures retain outbox work and retry instead of pretending completion", async () => {
  const { service, store, worker, queue, inputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.failReport = true;
  await assert.rejects(worker.process(message(upload.manifest.id)), /report unavailable/);
  assert.equal(queue.completed.length, 0);
  assert.ok(store.objects.has(`reports/${pendingAnalysisPath(upload.manifest.id)}`));
  store.failReport = false;
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 2);
  assert.equal(queue.completed.length, 1);
});

test("poison evidence retains errors, identity and hash with explicit bounded truncation", () => {
  const text = ("\\\u{1f600}\0").repeat(10000);
  const encoded = encodePoisonMessage({ ...message("invalid"), text, attempts: 5 }, "\n".repeat(5000));
  const evidence = JSON.parse(encoded);
  assert.equal(evidence.messageId, "invalid");
  assert.equal(evidence.body, text.slice(0, 2000));
  assert.equal(evidence.bodyTruncated, true);
  assert.equal(evidence.bodySha256, createHash("sha256").update(text).digest("hex"));
  assert.equal(evidence.errorTruncated, true);
  assert.equal(evidence.error.length, 2000);
  assert.equal(evidence.attempts, 5);
  assert.equal(new Date(evidence.quarantinedAt).toISOString(), evidence.quarantinedAt);
  assert.ok(Buffer.byteLength(encoded) < 64 * 1024);
});

test("busy lease defers duplicate processing and invalid queue messages are quarantined", async () => {
  const { service, store, queue, worker, inputs } = fixture();
  const upload = await service.checkIn("hello.ps1", Buffer.from("Write-Host 'test'"), actor, details);
  store.leased.add(`reports/${pendingAnalysisPath(upload.manifest.id)}`);
  await worker.process(message(upload.manifest.id));
  assert.equal(inputs.length, 0);
  assert.equal(queue.deferred.length, 1);
  queue.messages.push({ id: "invalid", receipt: "receipt", text: "not-a-guid", attempts: 5 });
  await worker.run();
  assert.deepEqual(queue.poisoned, ["invalid"]);
});
