import { createApp } from "./app.js";
import { createInMemorySimulation } from "./submission-simulation.js";
import { ManagedIdentityCredential } from "@azure/identity";
import { readCloudConfig } from "./cloud/config.js";
import { EntraAuthenticator } from "./cloud/auth.js";
import { GraphGroupAuthorizer } from "./cloud/membership.js";
import { ApplicationAuthorizer, AzureRbacAuthorizer } from "./cloud/administration.js";
import { defaultSiteTitle, siteTitleSchema } from "./layout.js";
import { BlobObjectStore } from "./cloud/store.js";
import { FoundryAnalyzer } from "./cloud/foundry.js";
import { CloudService } from "./cloud/service.js";
import type { CloudRuntime } from "./cloud/routes.js";
import { BlobAccessPolicy, EntraGroupDirectory } from "./cloud/access-policy.js";
import { KeyVaultCertificates } from "./cloud/certificates.js";
import { AdministrationService } from "./cloud/admin-routes.js";
import { ReleaseService } from "./cloud/releases.js";
import { CertificateBindingResolver } from "./cloud/certificate-binding.js";
import { AzureAnalysisModels } from "./cloud/analysis-models.js";
import { PolicyUnavailableError } from "./cloud/access-policy.js";
import { StoredSigningWorkflow } from "./cloud/signing-workflow.js";
import { AzureAuditRetention } from "./cloud/audit-retention.js";
import { KeyVaultSmtpPasswords } from "./cloud/email-settings.js";
import { EmailTests } from "./cloud/email-tests.js";
import { AzureExchangeSetup } from "./cloud/exchange-setup.js";
import { AzureScannerUpdates } from "./cloud/scanner-azure.js";
import { BlobScannerUpdates, ScannerUpdates } from "./cloud/scanner-updates.js";
import { ScannerCatalog } from "./cloud/scanner-catalog.js";
import { AzureOperationalLogs } from "./cloud/operational-logs.js";
import { logOperational } from "./operations.js";
import { AzureAnalysisQueue } from "./analysis/queue.js";
import { BlobWorkerEvents, WorkerEvents, workerEventsEnabled } from "./workers/events.js";
import { adoptScheduledWork } from "./workers/reconcile.js";
import { z } from "zod";
import { BlobWorkerAdministration, WorkerAdministration } from "./cloud/worker-administration.js";
import { AzureWorkerAdministration } from "./cloud/worker-azure.js";
import { scannerUpdatePending } from "./scanner-models.js";
import { AdminConflictError } from "./cloud/access-policy.js";

const port = Number(process.env.PORT || 3000);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("PORT muss eine ganze Zahl zwischen 1 und 65535 sein.");
}

if (process.env.LOCAL_UPLOAD_TEST !== undefined && !["true", "false"].includes(process.env.LOCAL_UPLOAD_TEST)) {
  throw new Error("LOCAL_UPLOAD_TEST muss true oder false sein.");
}
const localUploadTest = process.env.LOCAL_UPLOAD_TEST === "true";
if (process.env.LOCAL_WORKFLOW_SIMULATION !== undefined && !["true", "false"].includes(process.env.LOCAL_WORKFLOW_SIMULATION)) {
  throw new Error("LOCAL_WORKFLOW_SIMULATION muss true oder false sein.");
}
const simulateWorkflow = process.env.LOCAL_WORKFLOW_SIMULATION === "true";
if (simulateWorkflow && !localUploadTest) throw new Error("Simulation erfordert LOCAL_UPLOAD_TEST=true.");
if (process.env.CLOUD_PILOT !== undefined && !["true", "false"].includes(process.env.CLOUD_PILOT)) {
  throw new Error("CLOUD_PILOT muss true oder false sein.");
}
// This is the web composition root. Services receive production adapters here;
// HTTP handlers and tests share the same business services without constructing identities themselves.
let cloud: CloudRuntime | undefined;
let stopScannerUpdates: (() => void) | undefined;
let stopWorkerRecovery: (() => void) | undefined;
let stopWorkerAdministration: (() => void) | undefined;
if (process.env.ASYNC_POWERSHELL_ANALYSIS !== undefined && !["true", "false"].includes(process.env.ASYNC_POWERSHELL_ANALYSIS)) {
  throw new Error("ASYNC_POWERSHELL_ANALYSIS muss true oder false sein.");
}
if (process.env.CLOUD_PILOT === "true") {
  const config = readCloudConfig(process.env);
  const credential = new ManagedIdentityCredential();
  const store = new BlobObjectStore(config.storageAccount, credential);
  if (workerEventsEnabled(process.env) && process.env.ASYNC_POWERSHELL_ANALYSIS !== "true") throw new Error("Event workers require asynchronous analysis.");
  const environmentEvents = workerEventsEnabled(process.env);
  const workerRepository = config.administrationEnabled && process.env.ASYNC_POWERSHELL_ANALYSIS === "true"
    ? new BlobWorkerAdministration(config.storageAccount, credential) : undefined;
  let workers: WorkerAdministration | undefined;
  const eventRepository = environmentEvents || workerRepository ? new BlobWorkerEvents(config.storageAccount, credential) : undefined;
  const analysisQueueName = eventRepository ? z.string().regex(/^[a-z0-9-]{3,63}$/).parse(process.env.ANALYSIS_QUEUE ?? "code-analysis") : "code-analysis";
  const signingQueueName = eventRepository ? z.string().regex(/^[a-z0-9-]{3,63}$/).parse(process.env.SIGNING_QUEUE ?? "code-signing") : "code-signing";
  const events = eventRepository ? new WorkerEvents(eventRepository,
    new AzureAnalysisQueue(config.storageAccount, analysisQueueName, credential),
    new AzureAnalysisQueue(config.storageAccount, signingQueueName, credential),
    "web", async () => environmentEvents || (await workerRepository?.read())?.protocolEnabled === true) : undefined;
  const policies = config.administrationEnabled || config.accessPolicyEnabled ? new BlobAccessPolicy(config.storageAccount, credential,
    { requestor: [config.groups.requestor].filter(Boolean), approver: [config.groups.approver].filter(Boolean), auditor: [config.groups.auditor].filter(Boolean) }) : undefined;
  const graph = new GraphGroupAuthorizer(config.groups, credential, fetch, Date.now, policies);
  const groups = new ApplicationAuthorizer(graph, new AzureRbacAuthorizer(config, credential));
  const certificates = config.keyVaultUri ? new KeyVaultCertificates(config.keyVaultUri, credential) : undefined;
  if (policies) policies.workerEvents = events;
  const signingWorkflow = config.signingAutoActivate ? new StoredSigningWorkflow(store, events) : undefined;
  if (signingWorkflow && certificates) await signingWorkflow.reconcile(certificates);
  const bindings = policies && certificates ? new CertificateBindingResolver(policies, graph, certificates) : undefined;
  const scannerBackend = config.administrationEnabled ? new AzureScannerUpdates(config, credential) : undefined;
  const scanners = scannerBackend ? new ScannerUpdates(scannerBackend, new ScannerCatalog(),
    new BlobScannerUpdates(config.storageAccount, credential), store) : undefined;
  if (workerRepository && events && eventRepository) {
    const administration = new WorkerAdministration(new AzureWorkerAdministration(config, credential, store, events, eventRepository,
      undefined, { analysis: analysisQueueName, signing: signingQueueName }),
      workerRepository, store, environmentEvents);
    workers = administration;
    administration.beforeStart = async () => {
      if (scannerUpdatePending((await new BlobScannerUpdates(config.storageAccount, credential).read())?.phase ?? "completed")) {
        throw new AdminConflictError("Zuerst das laufende oder unbestaetigte Scanner-Update abschliessen.");
      }
    };
    if (scanners) scanners.beforeStart = () => administration.assertWritable();
  }
  cloud = {
    config, groups, platformAuthentication: Boolean(process.env.WEBSITE_INSTANCE_ID),
    authenticator: new EntraAuthenticator(config, groups),
    service: new CloudService(
      store,
      new FoundryAnalyzer(config, credential), config.deployment, config.maxCodeCharacters,
      process.env.ASYNC_POWERSHELL_ANALYSIS === "true",
    ),
    ...(config.administrationEnabled && policies && certificates && config.keyVaultUri ? { administration: new AdministrationService(
      policies, new EntraGroupDirectory(credential), certificates, store, policies, undefined,
      new AzureAnalysisModels(config, credential),
      signingWorkflow,
      new AzureAuditRetention(config, credential),
      process.env.WEBSITE_HOSTNAME ? `https://${process.env.WEBSITE_HOSTNAME}` : undefined,
      new KeyVaultSmtpPasswords(config.keyVaultUri, credential),
      new EmailTests(store, undefined, events),
      new AzureExchangeSetup(config, credential),
      scanners,
      new AzureOperationalLogs(config, credential),
      workers,
    ) } : {}),
    ...(workers ? { workerAdministration: workers } : {}),
  };
  cloud.service.certificateBindings = bindings;
  cloud.service.workerEvents = events;
  cloud.service.scannerSettings = scannerBackend;
  cloud.service.timestampSettings = policies ? { async timestampUrl() { return (await policies.read()).groups.timestampUrl; } } : undefined;
  cloud.service.analysisSettings = {
    async deployment() {
      if (!policies) return config.deployment;
      const snapshot = await policies.read();
      if (snapshot.warning) throw new PolicyUnavailableError("Analyseeinstellungen sind nicht bestaetigt. Administration pruefen.");
      return snapshot.groups.analysisDeployment ?? config.deployment;
    },
  };
  if (config.signingEnabled || signingWorkflow) {
    cloud.releases = new ReleaseService(cloud.service, store, bindings, policies);
    cloud.releases.workerEvents = events;
  }
  if (signingWorkflow && !config.signingEnabled) cloud.signingWorkflow = signingWorkflow;
  stopScannerUpdates = scanners?.startReconciliation();
  stopWorkerAdministration = workers?.startReconciliation();
  if (events && eventRepository) stopWorkerRecovery = events.startRecovery(() => eventRepository.bootstrap(() => adoptScheduledWork(store, events)));
}
const app = createApp({
  ...(process.env.WEBSITE_INSTANCE_ID ? { brandingDirectory: "/home/data/codesigning-branding" } : {}),
  siteTitle: siteTitleSchema.parse(process.env.SITE_TITLE ?? defaultSiteTitle),
  ...(process.env.UI_ORIGIN ? { uiOrigin: process.env.UI_ORIGIN } : {}),
  localUploadTest,
  ...(simulateWorkflow ? { simulation: createInMemorySimulation() } : {}),
  ...(cloud ? { cloud } : {}),
});
const server = app.listen(port, localUploadTest ? "127.0.0.1" : "0.0.0.0", () => {
  console.log(`Codesigning-Starter auf Port ${port}; ${cloud?.signingWorkflow ? "Signaturworkflow zertifikatsgesteuert." : cloud?.releases ? "Auditierter Signaturworkflow aktiv." : cloud ? "Cloud-Pilot aktiv, Signing deaktiviert." : "produktive Funktionen sind gesperrt."}`);
  if (cloud) logOperational("web.started");
  if (localUploadTest) console.log("Lokaler Upload-Test aktiv: nur Loopback, keine dauerhafte Speicherung.");
  if (simulateWorkflow) console.log("GitHub/Audit SIMULIERT: fluechtiger Speicher, keine externen Zugriffe.");
});

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.once(signal, () => {
    stopScannerUpdates?.();
    stopWorkerRecovery?.();
    stopWorkerAdministration?.();
    const timeout = setTimeout(() => process.exit(1), 10_000);
    timeout.unref();
    server.close(() => {
      clearTimeout(timeout);
      process.exit(0);
    });
  });
}
