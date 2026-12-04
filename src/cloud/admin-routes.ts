import { Router, json, type Request } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { accessGroupsSchema, accessViewSchema, analysisModelProvisionSchema, analysisModelCapacitySchema, analysisDeploymentSchema, certificateNameSchema, certificateReferenceSchema, certificateRequestSchema, auditRetentionActivationSchema } from "../admin-models.js";
import type { AccessPolicyRepository, CertificateOperationLock } from "./access-policy.js";
import { AdminConflictError, EntraGroupDirectory } from "./access-policy.js";
import { validatePfx, type CertificateManager } from "./certificates.js";
import type { CloudActor } from "./auth.js";
import type { ObjectStore } from "./store.js";
import { PilotForbiddenError, PilotInputError } from "./service.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { probeTimestampAuthority, TimestampError } from "./timestamp.js";
import type { AnalysisModelsSource } from "./analysis-models.js";
import type { SigningWorkflowActivation } from "./signing-workflow.js";
import type { AuditRetentionSource } from "./audit-retention.js";
import { applicationOriginSchema, emailSettingsRequestSchema, emailTestRequestSchema, type ExchangeSetupStatus } from "../email-models.js";
import { prepareEmailSettings, type SmtpPasswords } from "./email-settings.js";
import type { EmailTests } from "./email-tests.js";
import type { ExchangeSetupSource } from "./exchange-setup.js";
import { scannerNameSchema, scannerLatestSchema, scannerUpdateRequestSchema } from "../scanner-models.js";
import type { ScannerUpdates } from "./scanner-updates.js";
import type { ScannerCatalog } from "./scanner-catalog.js";
import { operationalQuerySchema } from "../operational-models.js";
import type { OperationalLogsSource } from "./operational-logs.js";
import { logOperational } from "../operations.js";
import { workerSettingsRequestSchema } from "../worker-settings-models.js";
import type { WorkerAdministration } from "./worker-administration.js";

export class AdminAuditCompletionError extends Error {}

export class AdministrationService {
  constructor(
    readonly policies: AccessPolicyRepository, readonly directory: Pick<EntraGroupDirectory, "get"> & Partial<Pick<EntraGroupDirectory, "search">>,
    readonly certificates: CertificateManager, private readonly store: ObjectStore,
    readonly locks: CertificateOperationLock,
    readonly probeTimestamp: (url: string) => Promise<void> = probeTimestampAuthority,
    readonly models?: AnalysisModelsSource,
    readonly signingWorkflow?: SigningWorkflowActivation,
    readonly retention?: AuditRetentionSource,
    readonly applicationOrigin?: string,
    readonly smtpPasswords?: SmtpPasswords,
    readonly emailTests?: EmailTests,
    readonly exchangeSetup?: ExchangeSetupSource,
    readonly scanners?: Pick<ScannerUpdates, "read" | "start" | "resolve"> & { catalog: Pick<ScannerCatalog, "latest"> },
    readonly operationalLogs?: OperationalLogsSource,
    readonly workers?: Pick<WorkerAdministration, "read" | "start"> & Partial<Pick<WorkerAdministration, "admit">>,
  ) {}
  async exchange(): Promise<ExchangeSetupStatus> {
    return this.exchangeSetup ? this.exchangeSetup.read() : { ready: false, reason: "not-prepared" };
  }
  async isReady(): Promise<boolean> {
    try { return !(await this.access()).warning && await this.certificates.isReady(); }
    catch { logOperational("web.readinessFailed"); return false; }
  }
  async access() {
    const snapshot = await this.policies.read();
    const ids = [...new Set([...snapshot.groups.requestor, ...snapshot.groups.approver, ...snapshot.groups.auditor])];
    return accessViewSchema.parse({ ...snapshot, directory: await Promise.all(ids.map(id => this.directory.get(id))) });
  }
  async activateSigning(certificate: Awaited<ReturnType<CertificateManager["importPfx"]>>) {
    if (this.signingWorkflow) {
      try { await this.signingWorkflow.activate(certificate); }
      catch (cause) {
        logOperational("web.requestFailed");
        throw new AdministrationUnavailableError("Zertifikat importiert, aber Signaturworkflow nicht bestaetigt. Status pruefen; Zertifikat nicht erneut importieren.");
      }
    }
    return certificate;
  }
  /**
   * Audit intent before invoking a mutation; this is not a distributed transaction.
   * A failed completion write can follow a successful cloud change, so callers must
   * surface uncertainty rather than imply rollback or automatically repeat the operation.
   */
  async audit<T>(actor: CloudActor, action: string, target: string, perform: () => Promise<T>): Promise<T> {
    if (!actor.roles.includes("Administrator")) throw new PilotForbiddenError("Administrationsrechte erforderlich.");
    const release = action === "workers.configure" ? undefined : await this.workers?.admit?.();
    try { return await this.recordAudit(actor, action, target, perform); }
    finally { await release?.(); }
  }
  private async recordAudit<T>(actor: CloudActor, action: string, target: string, perform: () => Promise<T>): Promise<T> {
    const operationId = randomUUID();
    const event = async (stage: string) => {
      try {
        await this.store.put("audit", `administration/${operationId}/${stage}.json`, Buffer.from(JSON.stringify({
          operationId, action, target, stage, occurredAt: new Date().toISOString(),
          actor: { tenantId: actor.tenantId, objectId: actor.objectId },
        })));
      } catch {
        throw new AdministrationUnavailableError(`Administrations-Audit (${stage}) konnte nicht gespeichert werden. Status pruefen; kein bestaetigter Erfolg.`);
      }
    };
    await event("started");
    let result: T;
    try { result = await perform(); }
    catch (error) {
      await event("failed");
      throw error;
    }
    try { await event("completed"); }
    catch { throw new AdminAuditCompletionError("Vorgang ausgefuehrt, aber Auditabschluss nicht bestaetigt. Status neu laden, nicht blind wiederholen."); }
    return result;
  }
}

export function createAdministrationRouter(service: AdministrationService | undefined, actorFor: (request: Request) => CloudActor) {
  const router = Router();
  router.use((request, response, next) => {
    response.set("Cache-Control", "no-store");
    if (!actorFor(request).roles.includes("Administrator")) { next(new PilotForbiddenError("Administrationsrechte erforderlich.")); return; }
    if (!service) {
      console.warn("Administration nicht im Azure-Setup aktiviert.");
      response.status(503).json({ error: "administration_disabled", message: "Administration ist noch nicht im Azure-Setup aktiviert." }); return;
    }
    if (!["GET", "HEAD"].includes(request.method)
      && (request.get("content-type")?.split(";")[0] !== "application/json" || request.get("content-encoding"))) {
      response.status(415).json({ error: "unsupported_body", message: "Unkomprimiertes application/json erforderlich." }); return;
    }
    next();
  });
  router.use(json({ limit: 750000, inflate: false }));
  if (!service) return router;
  function parse<T>(schema: z.ZodType<T>, value: unknown): T {
    const result = schema.safeParse(value);
    if (!result.success) throw new PilotInputError("Ungueltige Administrationsdaten. Feldformate und Laengen pruefen.");
    return result.data;
  }
  const name = (request: Request) => parse(certificateReferenceSchema, request.params.name);
  router.get("/groups", async (request, response) => {
    if (!service.directory.search) throw new AdministrationUnavailableError("Gruppensuche ist nicht konfiguriert.");
    const query = parse(z.string().trim().min(2).max(256).regex(/^[^\p{Cc}]+$/u), request.query.query);
    response.json(await service.directory.search(query));
  });
  router.get("/general", (_request, response) => { response.json({ costAnalysisUrl: service.retention?.costAnalysisUrl ?? null }); });
  router.get("/worker-settings", async (_request, response) => {
    if (!service.workers) throw new AdministrationUnavailableError("Worker-Verwaltung ist nicht konfiguriert.");
    response.json(await service.workers.read());
  });
  router.put("/worker-settings", async (request, response) => {
    const input = parse(workerSettingsRequestSchema, request.body);
    const workers = service.workers;
    if (!workers) throw new AdministrationUnavailableError("Worker-Verwaltung ist nicht konfiguriert.");
    response.status(202).json(await service.audit(actorFor(request), "workers.configure", `${input.mode}/${input.intervalSeconds}`,
      () => workers.start(input, actorFor(request))));
  });
  router.get("/operational-logs", async (request, response) => {
    if (!service.operationalLogs) throw new AdministrationUnavailableError("Betriebsprotokoll ist nicht konfiguriert.");
    response.json(await service.operationalLogs.read(parse(operationalQuerySchema, request.query)));
  });
  router.get("/audit-retention", async (_request, response) => {
    if (!service.retention) throw new AdministrationUnavailableError("Audit-WORM ist nicht konfiguriert.");
    response.json(await service.retention.read());
  });
  router.post("/audit-retention", async (request, response) => {
    const input = parse(auditRetentionActivationSchema, request.body);
    if (!service.retention) throw new AdministrationUnavailableError("Audit-WORM ist nicht konfiguriert.");
    const retention = service.retention;
    response.json(await service.audit(actorFor(request), "auditRetention.lock", `audit/${input.days}`,
      () => retention.activate(input.days, input.etag)));
  });
  router.get("/access", async (_request, response) => { response.json(await service.access()); });
  router.get("/email-notifications/exchange-setup", async (_request, response) => { response.json(await service.exchange()); });
  router.put("/email-notifications", async (request, response) => {
    const input = parse(emailSettingsRequestSchema, request.body);
    const origin = applicationOriginSchema.safeParse(service.applicationOrigin);
    if (!origin.success) throw new AdministrationUnavailableError("Vertrauenswuerdige HTTPS-Anwendungsadresse fehlt. WEBSITE_HOSTNAME pruefen.");
    const snapshot = await service.policies.read();
    if (snapshot.warning) throw new AdministrationUnavailableError("Einstellungen nicht bestaetigt. Zuerst neu laden.");
    if (snapshot.revision !== input.revision) throw new AdminConflictError("Einstellungen wurden inzwischen geaendert. Neu laden.");
    await service.audit(actorFor(request), "emailNotifications.update", input.mode, async () => {
      const exchange = input.mode === "exchange" ? await service.exchange() : undefined;
      const emailNotifications = await prepareEmailSettings(input, snapshot.groups.emailNotifications, origin.data, service.smtpPasswords, new Date(), exchange);
      return service.policies.save(input.revision, { ...snapshot.groups, emailNotifications }, actorFor(request));
    });
    response.json(await service.access());
  });
  router.post("/email-notifications/test", async (request, response) => {
    const input = parse(emailTestRequestSchema, request.body);
    const origin = applicationOriginSchema.safeParse(service.applicationOrigin);
    if (!origin.success || !service.emailTests) throw new AdministrationUnavailableError("E-Mail-Testdienst oder HTTPS-Anwendungsadresse fehlt.");
    const snapshot = await service.policies.read();
    if (snapshot.warning) throw new AdministrationUnavailableError("Einstellungen nicht bestaetigt. Zuerst neu laden.");
    if (snapshot.revision !== input.revision) throw new AdminConflictError("Einstellungen wurden inzwischen geaendert. Neu laden.");
    const tests = service.emailTests;
    response.status(202).json(await service.audit(actorFor(request), "emailNotifications.test", input.id, async () =>
      tests.enqueue(input, actorFor(request), snapshot.groups.emailNotifications, origin.data, service.smtpPasswords,
        input.settings.mode === "exchange" ? await service.exchange() : undefined)));
  });
  router.get("/email-notifications/test/:id", async (request, response) => {
    if (!service.emailTests) throw new AdministrationUnavailableError("E-Mail-Testdienst ist nicht konfiguriert.");
    response.json(await service.emailTests.status(parse(z.uuid(), request.params.id), actorFor(request).tenantId));
  });
  router.get("/analysis-models", async (_request, response) => {
    if (!service.models) throw new AdministrationUnavailableError("Analysemodellauswahl ist nicht konfiguriert.");
    response.json(await service.models.list());
  });
  router.get("/scanners", async (_request, response) => {
    if (!service.scanners) throw new AdministrationUnavailableError("Scanner-Updateverwaltung ist nicht konfiguriert.");
    response.json(await service.scanners.read());
  });
  router.get("/scanners/:scanner/latest", async (request, response) => {
    if (!service.scanners) throw new AdministrationUnavailableError("Scanner-Updateverwaltung ist nicht konfiguriert.");
    const scanner = parse(scannerNameSchema, request.params.scanner);
    response.json(scannerLatestSchema.strip().parse(await service.scanners.catalog.latest(scanner)));
  });
  router.post("/scanners/update", async (request, response) => {
    const input = parse(scannerUpdateRequestSchema, request.body);
    const scanners = service.scanners;
    if (!scanners) throw new AdministrationUnavailableError("Scanner-Updateverwaltung ist nicht konfiguriert.");
    response.status(202).json(await service.audit(actorFor(request), "scanners.update", `${input.scanner}/${input.currentVersion}/${input.version}`,
      () => scanners.start(input, actorFor(request))));
  });
  router.post("/scanners/resolve", async (request, response) => {
    const input = parse(z.object({ id: z.uuid(), confirmed: z.literal(true) }).strict(), request.body);
    const scanners = service.scanners;
    if (!scanners) throw new AdministrationUnavailableError("Scanner-Updateverwaltung ist nicht konfiguriert.");
    response.json(await service.audit(actorFor(request), "scanners.resolve", input.id, () => scanners.resolve(input.id)));
  });
  router.post("/analysis-models/deploy", async (request, response) => {
    const deploy = service.models?.deploy?.bind(service.models);
    if (!deploy) throw new AdministrationUnavailableError("Modellbereitstellung ist nicht konfiguriert.");
    const input = parse(analysisModelProvisionSchema, request.body);
    const policy = await service.policies.read();
    if (policy.warning) throw new AdministrationUnavailableError("Einstellungen nicht bestaetigt; keine Modellbereitstellung.");
    if (policy.revision !== input.revision) throw new AdminConflictError("Einstellungen wurden inzwischen geaendert. Neu laden.");
    const deployment = await service.audit(actorFor(request), "analysisModel.deploy", `${input.model}/${input.sku}/${input.capacity}`,
      () => deploy(input.model, input));
    response.status(201).json({ deployment });
  });
  router.put("/analysis-models/:deployment/capacity", async (request, response) => {
    const deployment = parse(analysisDeploymentSchema, request.params.deployment);
    const input = parse(analysisModelCapacitySchema, request.body);
    const setCapacity = service.models?.setCapacity?.bind(service.models);
    if (!setCapacity) throw new AdministrationUnavailableError("Kapazitaetsaenderung ist nicht konfiguriert.");
    const policy = await service.policies.read();
    if (policy.warning) throw new AdministrationUnavailableError("Einstellungen nicht bestaetigt; keine Kapazitaetsaenderung.");
    if (policy.revision !== input.revision) throw new AdminConflictError("Einstellungen wurden inzwischen geaendert. Neu laden.");
    await service.audit(actorFor(request), "analysisModel.capacity", `${deployment}/${input.expectedCapacity}/${input.capacity}`,
      () => service.locks.withCertificateLock(deployment, async verify => {
        await verify();
        await setCapacity(deployment, input.capacity, input.expectedCapacity, verify);
      }));
    response.json({ deployment, capacity: input.capacity });
  });
  router.get("/groups/:id", async (request, response) => { response.json(await service.directory.get(parse(z.uuid(), request.params.id))); });
  router.put("/access", async (request, response) => {
    const input = parse(z.object({ revision: z.string().min(1).max(100), groups: accessGroupsSchema }).strict(), request.body);
    const groups = await Promise.all([...new Set([...input.groups.requestor, ...input.groups.approver, ...input.groups.auditor])].map(id => service.directory.get(id)));
    if (groups.some(group => !group.available)) throw new PilotInputError("Nicht auffindbare Gruppen zuerst entfernen.");
    const snapshot = await service.policies.read();
    if (snapshot.revision !== input.revision) throw new AdminConflictError("Einstellungen wurden inzwischen geaendert. Neu laden.");
    const previous = snapshot.groups;
    if (JSON.stringify(input.groups.emailNotifications) !== JSON.stringify(previous.emailNotifications)) {
      throw new PilotInputError("E-Mail-Einstellungen nur ueber den E-Mail-Konfigurationsbereich speichern.");
    }
    let modelTarget: string | undefined;
    if (input.groups.analysisDeployment !== previous.analysisDeployment) {
      if (!service.models) throw new AdministrationUnavailableError("Analysemodellauswahl ist nicht konfiguriert.");
      modelTarget = input.groups.analysisDeployment ?? service.models.defaultDeployment;
      await service.models.validate(modelTarget);
    }
    const current = previous.certificates ?? {};
    for (const [groupId, name] of Object.entries(input.groups.certificates ?? {})) {
      if (current[groupId] === name) continue;
      const expiry = await service.certificates.expiry(name);
      if (!expiry) throw new PilotInputError(`Zertifikat „${name}“ nicht gefunden oder noch ohne signierte Zertifikatsantwort.`);
      if (Date.parse(expiry.expiresAt) <= Date.now()) throw new PilotInputError(`Zertifikat „${expiry.name}“ ist abgelaufen und kann nicht zugeordnet werden.`);
    }
    if (input.groups.timestampUrl && input.groups.timestampUrl !== previous.timestampUrl) {
      try { await service.probeTimestamp(input.groups.timestampUrl); }
      catch (error) {
        throw new PilotInputError(`Zeitstempelserver nicht gespeichert: ${error instanceof TimestampError ? error.message : "Testanfrage fehlgeschlagen."}`);
      }
    }
    const saved = await service.audit(actorFor(request), modelTarget ? "analysisModel.update" : "accessGroups.update",
      modelTarget ?? "access-groups",
      () => service.policies.save(input.revision, input.groups, actorFor(request)));
    response.json(accessViewSchema.parse({ ...saved, directory: groups }));
  });
  router.get("/certificates", async (_request, response) => {
    const certificates = await service.certificates.list();
    await service.signingWorkflow?.reconcile({ async list() { return certificates; } });
    response.json({ certificates });
  });
  router.post("/certificates", async (request, response) => {
    const input = parse(certificateRequestSchema, request.body);
    await service.audit(actorFor(request), "certificate.request", input.name,
      () => service.locks.withCertificateLock(input.name, verify => service.certificates.create(input, verify)));
    response.status(202).json({ name: input.name, status: "PENDING" });
  });
  router.get("/certificates/:name/csr", async (request, response) => {
    const id = name(request);
    response.json({ name: id, csrPem: await service.certificates.csr(id) });
  });
  const binarySchema = z.string().min(4).max(682668).regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/);
  function decode(value: string) {
    const bytes = Buffer.from(value, "base64");
    if (bytes.length > 512000 || bytes.toString("base64") !== value) throw new PilotInputError("Ungueltige Datei; maximal 512000 Bytes.");
    return bytes;
  }
  const pfxSchema = z.object({ contentBase64: binarySchema, password: z.string().max(1024).regex(/^[^\r\n\0]*$/) }).strict();
  router.post("/certificates/pfx/validate", async (request, response) => {
    const input = parse(pfxSchema, request.body);
    const bytes = decode(input.contentBase64);
    try {
      await validatePfx(bytes, input.password);
      response.json({ valid: true });
    } finally { bytes.fill(0); input.password = ""; input.contentBase64 = ""; request.body = undefined; }
  });
  router.post("/certificates/:name/pfx", async (request, response) => {
    const id = parse(certificateNameSchema, request.params.name);
    const input = parse(pfxSchema, request.body);
    const bytes = decode(input.contentBase64);
    try {
      response.status(201).json(await service.audit(actorFor(request), "certificate.importPfx", id,
        () => service.locks.withCertificateLock(id, async verify =>
          service.activateSigning(await service.certificates.importPfx(id, bytes, input.password, verify)))));
    } finally { bytes.fill(0); input.password = ""; input.contentBase64 = ""; request.body = undefined; }
  });
  router.post("/certificates/:name/merge", async (request, response) => {
    const id = name(request);
    const input = parse(z.object({ contentBase64: binarySchema }).strict(), request.body);
    const bytes = decode(input.contentBase64);
    try { response.json(await service.audit(actorFor(request), "certificate.merge", id,
      () => service.locks.withCertificateLock(id, async verify =>
        service.activateSigning(await service.certificates.merge(id, bytes, verify))))); }
    finally { bytes.fill(0); request.body = undefined; }
  });
  router.delete("/certificates/:name", async (request, response) => {
    const id = name(request);
    const input = parse(z.object({ confirmName: certificateReferenceSchema }).strict(), request.body);
    if (id !== input.confirmName) throw new PilotInputError("Zertifikatsnamen zum Loeschen exakt bestaetigen.");
    await service.audit(actorFor(request), "certificate.delete", id,
      () => service.locks.withCertificateLock(id, verify => service.certificates.remove(id, verify)));
    response.json({ name: id, status: "SOFT_DELETED", retentionDays: 90 });
  });
  return router;
}
