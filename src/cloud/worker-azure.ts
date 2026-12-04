import { createHash } from "node:crypto";
import type { TokenCredential } from "@azure/identity";
import { RestError } from "@azure/storage-blob";
import { z } from "zod";
import type { WorkerSettings } from "../worker-settings-models.js";
import type { CloudConfig } from "./config.js";
import type { WorkerAdministrationBackend, WorkerBaseline } from "./worker-administration.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { AdminConflictError } from "./access-policy.js";
import { canonicalAdministrationValue as canonical } from "./administration-state.js";
import { scannerResponseText } from "./scanner-catalog.js";
import type { BlobWorkerEvents, WorkerEvents } from "../workers/events.js";
import { adoptScheduledWork } from "../workers/reconcile.js";
import type { AnalysisStore } from "./store.js";
import { logOperational } from "../operations.js";

const hash = (value: unknown) => createHash("sha256").update(canonical(value)).digest("hex");
const tagsSchema = z.record(z.string(), z.string());
const envSchema = z.object({ name: z.string(), value: z.string().optional(), secretRef: z.string().optional() }).passthrough();
const triggerSchema = z.object({
  triggerType: z.enum(["Schedule", "Event", "Manual"]),
  scheduleTriggerConfig: z.unknown().optional(),
  eventTriggerConfig: z.unknown().optional(),
  manualTriggerConfig: z.unknown().optional(),
}).passthrough();
const jobSchema = z.object({
  id: z.string(), tags: tagsSchema, etag: z.string().optional(),
  identity: z.object({ userAssignedIdentities: z.record(z.string(), z.unknown()) }).passthrough(),
  properties: z.object({
    provisioningState: z.string(), environmentId: z.string(),
    configuration: triggerSchema,
    template: z.object({ containers: z.array(z.object({
      name: z.string(), image: z.string(), env: z.array(envSchema),
    }).passthrough()).length(1) }).passthrough(),
  }).passthrough(),
});
type Job = z.infer<typeof jobSchema>;
type Trigger = Pick<Job["properties"]["configuration"], "triggerType" | "scheduleTriggerConfig" | "eventTriggerConfig" | "manualTriggerConfig">;
const changedEnv = new Set(["WORKER_EVENT_TRIGGERS", "SIGNING_QUEUE", "ANALYSIS_QUEUE"]);
const triggerKeys = new Set(["triggerType", "scheduleTriggerConfig", "eventTriggerConfig", "manualTriggerConfig"]);
function trigger(job: Job): Trigger {
  const config = job.properties.configuration;
  return { triggerType: config.triggerType,
    ...(config.triggerType === "Schedule" ? { scheduleTriggerConfig: config.scheduleTriggerConfig } : {}),
    ...(config.triggerType === "Event" ? { eventTriggerConfig: config.eventTriggerConfig } : {}),
    ...(config.triggerType === "Manual" ? { manualTriggerConfig: config.manualTriggerConfig } : {}) };
}
const manual: Trigger = { triggerType: "Manual", manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 } };
function unchanged(job: Job) {
  return hash({
    identity: job.identity, environmentId: job.properties.environmentId, tags: job.tags,
    configuration: Object.fromEntries(Object.entries(job.properties.configuration).filter(([key]) => !triggerKeys.has(key))),
    template: { ...job.properties.template, containers: job.properties.template.containers.map(container => ({
      ...container, env: container.env.filter(value => !changedEnv.has(value.name)),
    })) },
  });
}
function environment(job: Job, name: string) { return job.properties.template.containers[0]!.env.find(value => value.name === name)?.value; }
function roleAssignmentName(...parts: string[]) {
  const bytes = createHash("sha256").update(parts.map(part => part.toLowerCase()).join("|")).digest();
  bytes[6] = (bytes[6]! & 15) | 64; bytes[8] = (bytes[8]! & 63) | 128;
  const hex = bytes.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export class AzureWorkerAdministration implements WorkerAdministrationBackend {
  private readonly groupId: string;
  constructor(private readonly config: Pick<CloudConfig, "subscriptionId" | "resourceGroupName" | "storageAccount">,
    private readonly credential: TokenCredential, private readonly store: AnalysisStore,
    private readonly events: Pick<WorkerEvents, "prepare">, private readonly eventRepository: Pick<BlobWorkerEvents, "bootstrap" | "bootstrapped">,
    private readonly transport: typeof fetch = fetch,
    private readonly queues = { analysis: "code-analysis", signing: "code-signing" }) {
    this.groupId = `/subscriptions/${config.subscriptionId}/resourceGroups/${encodeURIComponent(config.resourceGroupName)}`;
  }
  private async arm(path: string, version: string, method = "GET", body?: unknown, etag?: string): Promise<unknown> {
    const url = new URL(`https://management.azure.com${path}`);
    if (url.origin !== "https://management.azure.com" || (url.pathname !== this.groupId
      && !url.pathname.toLowerCase().startsWith(`${this.groupId.toLowerCase()}/`))) throw new Error("Untrusted worker management scope.");
    url.searchParams.set("api-version", version);
    const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: AbortSignal.timeout(10000) });
    if (!token) throw new AdministrationUnavailableError("Worker-Verwaltung: Azure-Token fehlt.");
    const response = await this.transport(url, {
      method, headers: { Authorization: `Bearer ${token.token}`,
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}), ...(etag ? { "If-Match": etag } : {}) },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(15000), redirect: "error",
    });
    if (response.status === 404 && method === "GET") { await response.body?.cancel(); return undefined; }
    if (!response.ok) {
      await response.body?.cancel();
      if (response.status === 412) throw new AdminConflictError("Worker-Konfiguration wurde parallel geaendert. Kein automatisches Ueberschreiben.");
      throw new AdministrationUnavailableError(`Worker-Verwaltung: Azure-Anforderung fehlgeschlagen (HTTP ${response.status}). Berechtigungen und Azure-Status pruefen.`);
    }
    const text = await scannerResponseText(response, 2_000_000);
    return text ? JSON.parse(text) as unknown : undefined;
  }
  private async list(path: string, version: string): Promise<unknown[]> {
    const result: unknown[] = [];
    let next: string | null = path;
    for (let page = 0; next && page < 20; page++) {
      const value = z.object({ value: z.array(z.unknown()), nextLink: z.string().nullable().optional() }).parse(await this.arm(next, version));
      result.push(...value.value); next = null;
      if (value.nextLink) {
        const url = new URL(value.nextLink);
        if (url.origin !== "https://management.azure.com" || url.pathname.toLowerCase() !== path.split("?")[0]!.toLowerCase()) {
          throw new AdministrationUnavailableError("Worker-Verwaltung: ungueltige Azure-Folgeseite.");
        }
        next = `${url.pathname}${url.search}`;
      }
    }
    if (next) throw new AdministrationUnavailableError("Worker-Verwaltung: Azure-Auflistung ist unvollstaendig.");
    return result;
  }
  private async installation(base?: WorkerBaseline) {
    const group = z.object({ tags: tagsSchema }).parse(await this.arm(this.groupId, "2021-04-01"));
    const owner = group.tags.CodeSigningOwner;
    const suffix = owner?.match(/^codesigning-([a-f0-9]{12})$/)?.[1];
    const name = group.tags.CodeSigningBaseName ?? "";
    if (!suffix || name.length > 30 || name.length === 1 || (name !== "" && !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(name))) {
      throw new AdministrationUnavailableError("Code-Signer-Installation nicht bestaetigt.");
    }
    const prefix = name ? `${name}-` : "";
    const jobId = (kind: string) => `${this.groupId}/providers/Microsoft.App/jobs/job-${kind}-${prefix}${suffix}`;
    const appId = `${this.groupId}/providers/Microsoft.Web/sites/app-${name || "cs"}-${suffix}`;
    const storageId = `${this.groupId}/providers/Microsoft.Storage/storageAccounts/${this.config.storageAccount}`;
    const [analysis, signing, app, storage, analysisIdentity, signingIdentity, webConfig] = await Promise.all([
      this.arm(jobId("pssa"), "2025-01-01").then(value => jobSchema.parse(value)),
      this.arm(jobId("signing"), "2025-01-01").then(value => jobSchema.parse(value)),
      this.arm(appId, "2023-12-01").then(value => z.object({ id: z.string(), tags: tagsSchema,
        identity: z.object({ principalId: z.uuid() }) }).parse(value)),
      this.arm(storageId, "2025-01-01").then(value => z.object({ id: z.string(), tags: tagsSchema }).parse(value)),
      this.arm(`${this.groupId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-analysis-${prefix}${suffix}`, "2023-01-31")
        .then(value => z.object({ id: z.string(), properties: z.object({ principalId: z.uuid(), clientId: z.uuid() }) }).parse(value)),
      this.arm(`${this.groupId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-signing-${prefix}${suffix}`, "2023-01-31")
        .then(value => z.object({ id: z.string(), properties: z.object({ principalId: z.uuid(), clientId: z.uuid() }) }).parse(value)),
      this.arm(`${appId}/config/web`, "2023-12-01").then(value => z.object({ properties: z.object({ alwaysOn: z.boolean() }) }).parse(value)),
    ]);
    for (const [resource, id] of [[analysis, jobId("pssa")], [signing, jobId("signing")], [app, appId], [storage, storageId]] as const) {
      if (resource.id.toLowerCase() !== decodeURIComponent(id).toLowerCase() || resource.tags.CodeSigningOwner !== owner) {
        throw new AdministrationUnavailableError("Worker-Verwaltung: Ressourcenbesitz ist nicht eindeutig bestaetigt.");
      }
    }
    for (const [job, identity, repository] of [[analysis, analysisIdentity, "pssa-worker"], [signing, signingIdentity, "signer"]] as const) {
      if (!Object.keys(job.identity.userAssignedIdentities).some(id => id.toLowerCase() === identity.id.toLowerCase())
        || environment(job, "AZURE_CLIENT_ID")?.toLowerCase() !== identity.properties.clientId.toLowerCase()
        || environment(job, "AZURE_STORAGE_ACCOUNT") !== this.config.storageAccount
        || !new RegExp(`^cr${(name || "cs").replaceAll("-", "")}${suffix}\\.azurecr\\.io/${repository}@sha256:[a-f0-9]{64}$`).test(job.properties.template.containers[0]!.image)
        || job.tags.CodeSigningScannerProtocol !== "1" || job.tags.CodeSigningScannerImage !== job.properties.template.containers[0]!.image) {
        throw new AdministrationUnavailableError("Worker-Verwaltung erfordert gemeinsam aktualisierte, unveraenderliche Worker-Images und bestaetigte Identitaeten.");
      }
    }
    const signerEnabled = environment(signing, "SIGNING_ENABLED") === "true" || environment(signing, "SIGNING_AUTO_ACTIVATE") === "true";
    const snapshot: WorkerBaseline = { analysis: unchanged(analysis), signing: unchanged(signing), signerEnabled,
      analysisTrigger: hash(trigger(analysis)), signingTrigger: hash(trigger(signing)) };
    if (base && (snapshot.analysis !== base.analysis || snapshot.signing !== base.signing || snapshot.signerEnabled !== base.signerEnabled)) {
      throw new AdminConflictError("Worker-Konfiguration wurde parallel geaendert. Kein automatisches Ueberschreiben.");
    }
    return { analysis, signing, app, storage, analysisIdentity, signingIdentity, webConfig, snapshot };
  }
  private desired(kind: "analysis" | "signing", settings: WorkerSettings, enabled: boolean, identity: string): Trigger {
    if (!enabled) return manual;
    if (settings.mode === "schedule") return { triggerType: "Schedule",
      scheduleTriggerConfig: { cronExpression: settings.intervalSeconds === 60 ? "* * * * *" : "*/2 * * * *", parallelism: 1, replicaCompletionCount: 1 } };
    return { triggerType: "Event", eventTriggerConfig: { parallelism: 1, replicaCompletionCount: 1, scale: {
      minExecutions: 0, maxExecutions: 1, pollingInterval: 60, rules: [{
        name: `${kind === "analysis" ? "analysis" : "signing"}-queue`, type: "azure-queue", identity,
        metadata: { accountName: this.config.storageAccount, queueName: kind === "analysis" ? "code-analysis" : "code-signing",
          queueLength: "1", queueLengthStrategy: "visibleonly" },
      }],
    } } };
  }
  private async permits(id: string, actions: string[]) {
    const permissions = z.array(z.object({ actions: z.array(z.string()), notActions: z.array(z.string()) }))
      .parse(await this.list(`${id}/providers/Microsoft.Authorization/permissions`, "2022-04-01"));
    const matches = (pattern: string, action: string) =>
      new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*")}$`, "i").test(action);
    return actions.every(action => permissions.some(permission => permission.actions.some(pattern => matches(pattern, action))
      && !permission.notActions.some(pattern => matches(pattern, action))));
  }
  async inspect(intervalSeconds: 60 | 120) {
    const installation = await this.installation();
    const { analysis, signing, snapshot, storage, webConfig } = installation;
    const permitted = await Promise.all([
      this.permits(analysis.id, ["Microsoft.App/jobs/write", "Microsoft.App/jobs/executions/read"]),
      this.permits(signing.id, ["Microsoft.App/jobs/write", "Microsoft.App/jobs/executions/read"]),
      this.permits(storage.id, ["Microsoft.Storage/storageAccounts/blobServices/containers/write",
        "Microsoft.Storage/storageAccounts/queueServices/queues/write", "Microsoft.Authorization/roleAssignments/write"]),
    ]);
    const analysisTrigger = trigger(analysis), signingTrigger = trigger(signing);
    let current: WorkerSettings | null = null;
    const cron = z.object({ cronExpression: z.string() }).safeParse(analysisTrigger.scheduleTriggerConfig);
    const seconds = cron.success && ["* * * * *", "*/1 * * * *"].includes(cron.data.cronExpression) ? 60
      : cron.success && cron.data.cronExpression === "*/2 * * * *" ? 120 : null;
    if (analysisTrigger.triggerType === "Schedule" && seconds
      && (!snapshot.signerEnabled || signingTrigger.triggerType === "Schedule"
        && z.object({ cronExpression: z.string() }).parse(signingTrigger.scheduleTriggerConfig).cronExpression === cron.data?.cronExpression)) {
      current = { mode: "schedule", intervalSeconds: seconds };
    } else if (analysisTrigger.triggerType === "Event" && (!snapshot.signerEnabled || signingTrigger.triggerType === "Event")) {
      current = { mode: "event", intervalSeconds };
    }
    const reason = !webConfig.properties.alwaysOn ? "Worker-Verwaltung erfordert eine dauerhaft verfuegbare Web-App (Always On)."
      : this.queues.analysis !== "code-analysis" || this.queues.signing !== "code-signing"
        ? "Worker-Verwaltung erfordert die festen Queues code-analysis und code-signing. Web-Konfiguration pruefen."
      : !permitted.every(Boolean) ? "Worker-Verwaltungsrechte fehlen. infra/worker-administration.bicep gesondert pruefen und freigeben."
      : [analysis, signing].some(job => job.properties.provisioningState !== "Succeeded") ? "Azure-Worker-Bereitstellung ist noch nicht abgeschlossen." : null;
    return { current, base: snapshot, revision: hash([snapshot, analysisTrigger, signingTrigger,
      analysis.properties.template.containers[0]!.env, signing.properties.template.containers[0]!.env]), canChange: reason === null, reason };
  }
  private async setJob(job: Job, selected: Trigger, protocol?: boolean, kind?: "analysis" | "signing") {
    const container = job.properties.template.containers[0]!;
    const needed: Record<string, string> = protocol ? { WORKER_EVENT_TRIGGERS: "true", SIGNING_QUEUE: "code-signing",
      ...(kind === "analysis" ? { ANALYSIS_QUEUE: "code-analysis" } : {}) } : {};
    if (hash(trigger(job)) === hash(selected) && Object.entries(needed).every(([name, value]) => environment(job, name) === value)) return;
    const configuration = { ...Object.fromEntries(Object.entries(job.properties.configuration).filter(([key]) => !triggerKeys.has(key))),
      scheduleTriggerConfig: null, eventTriggerConfig: null, manualTriggerConfig: null, ...selected };
    const env = [...container.env.filter(value => !(value.name in needed)), ...Object.entries(needed).map(([name, value]) => ({ name, value }))];
    await this.arm(job.id, "2025-01-01", "PATCH", { properties: {
      configuration, ...(protocol ? { template: { ...job.properties.template, containers: [{ ...container, env }] } } : {}),
    } }, job.etag);
  }
  async pause(base: WorkerBaseline, verifyLease: () => Promise<void> = async () => {}) {
    const installation = await this.installation(base);
    for (const [kind, job] of [["analysis", installation.analysis], ["signing", installation.signing]] as const) {
      if (job.properties.provisioningState !== "Succeeded") return false;
      const actual = hash(trigger(job));
      if (actual !== base[kind === "analysis" ? "analysisTrigger" : "signingTrigger"] && actual !== hash(manual)) {
        throw new AdminConflictError("Worker-Trigger wurde parallel geaendert. Status pruefen.");
      }
      if (actual !== hash(manual)) { await verifyLease(); await this.setJob(job, manual); return false; }
    }
    return true;
  }
  async idle(base: WorkerBaseline) {
    const installation = await this.installation(base);
    for (const job of [installation.analysis, installation.signing]) {
      if (hash(trigger(job)) !== hash(manual)) throw new AdminConflictError("Worker-Trigger wurde parallel geaendert. Status pruefen.");
      const executions = z.array(z.object({ properties: z.object({ status: z.string() }) }))
        .parse(await this.list(`${job.id}/executions`, "2025-01-01"));
      if (executions.some(execution => !["Succeeded", "Failed", "Stopped"].includes(execution.properties.status))) return false;
    }
    return true;
  }
  async prepare(base: WorkerBaseline, verifyLease: () => Promise<void> = async () => {}) {
    const installation = await this.installation(base);
    const { storage, app, analysisIdentity, signingIdentity } = installation;
    const outbox = `${storage.id}/blobServices/default/containers/worker-events`;
    const analysisQueue = `${storage.id}/queueServices/default/queues/code-analysis`;
    const signingQueue = `${storage.id}/queueServices/default/queues/code-signing`;
    const poison = `${storage.id}/queueServices/default/queues/code-signing-poison`;
    for (const scope of [outbox, analysisQueue, signingQueue, poison]) {
      const value = await this.arm(scope, "2025-01-01");
      if (value === undefined) {
        await verifyLease();
        await this.arm(scope, "2025-01-01", "PUT", { properties: scope === outbox ? { publicAccess: "None" } : {} });
        return false;
      }
      if (scope === outbox && z.object({ properties: z.object({ publicAccess: z.string().optional() }) }).parse(value).properties.publicAccess !== "None") {
        throw new AdministrationUnavailableError("Worker-Outbox muss privat sein. Storage-Konfiguration pruefen.");
      }
    }
    const role = (id: string) => `/subscriptions/${this.config.subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/${id}`;
    const blob = role("ba92f5b4-2d11-453d-a403-e96b0029c9fe"), sender = role("c6a89b2d-59bc-44d0-9896-0f6e12d7b80a"),
      consumer = role("974c5e8b-45b9-4653-ba55-5f855dd0fb88");
    const web = app.identity.principalId, analysis = analysisIdentity.properties.principalId, signing = signingIdentity.properties.principalId;
    const grants = [[outbox, web, blob], [outbox, analysis, blob], [outbox, signing, blob],
      [analysisQueue, web, sender], [signingQueue, web, sender], [signingQueue, analysis, sender],
      [signingQueue, signing, consumer], [poison, signing, consumer]] as const;
    for (const [scope, principalId, roleDefinitionId] of grants) {
      const existing = z.array(z.object({ properties: z.object({
        scope: z.string(), principalId: z.string(), roleDefinitionId: z.string(), condition: z.string().nullable().optional(),
      }) })).parse(await this.list(`${scope}/providers/Microsoft.Authorization/roleAssignments?$filter=atScope()`, "2022-04-01"));
      if (existing.some(assignment => assignment.properties.scope.toLowerCase() === scope.toLowerCase()
        && assignment.properties.principalId.toLowerCase() === principalId.toLowerCase()
        && assignment.properties.roleDefinitionId.toLowerCase() === roleDefinitionId.toLowerCase() && !assignment.properties.condition)) continue;
      await verifyLease();
      await this.arm(`${scope}/providers/Microsoft.Authorization/roleAssignments/${roleAssignmentName(scope, principalId, roleDefinitionId)}`,
        "2022-04-01", "PUT", { properties: { principalId, principalType: "ServicePrincipal", roleDefinitionId } });
      return false;
    }
    return true;
  }
  async adopt(id: string) {
    try {
      await this.eventRepository.bootstrap(() => adoptScheduledWork(this.store, this.events), id);
      return await this.eventRepository.bootstrapped(id);
    } catch (error) {
      if (!(error instanceof RestError && error.statusCode === 403)) throw error;
      logOperational("web.requestFailed", { correlationId: id }, error);
      return false;
    }
  }
  async configure(base: WorkerBaseline, target: WorkerSettings, protocolEnabled: boolean, verifyLease: () => Promise<void> = async () => {}) {
    const installation = await this.installation(base);
    for (const [kind, job] of [["analysis", installation.analysis], ["signing", installation.signing]] as const) {
      if (job.properties.provisioningState !== "Succeeded") return false;
      const desired = this.desired(kind, target, kind === "analysis" || base.signerEnabled,
        installation[kind === "analysis" ? "analysisIdentity" : "signingIdentity"].id);
      if (![hash(manual), hash(desired)].includes(hash(trigger(job)))) throw new AdminConflictError("Worker-Trigger wurde parallel geaendert. Status pruefen.");
      if (hash(trigger(job)) !== hash(desired) || protocolEnabled
        && (environment(job, "WORKER_EVENT_TRIGGERS") !== "true" || environment(job, "SIGNING_QUEUE") !== "code-signing"
          || kind === "analysis" && environment(job, "ANALYSIS_QUEUE") !== "code-analysis")) {
        await verifyLease(); await this.setJob(job, desired, protocolEnabled, kind); return false;
      }
    }
    return true;
  }
  async verify(base: WorkerBaseline, target: WorkerSettings, protocolEnabled: boolean) {
    const installation = await this.installation(base);
    return ([["analysis", installation.analysis], ["signing", installation.signing]] as const).every(([kind, job]) =>
      job.properties.provisioningState === "Succeeded"
      && hash(trigger(job)) === hash(this.desired(kind, target, kind === "analysis" || base.signerEnabled,
        installation[kind === "analysis" ? "analysisIdentity" : "signingIdentity"].id))
      && (!protocolEnabled || environment(job, "WORKER_EVENT_TRIGGERS") === "true" && environment(job, "SIGNING_QUEUE") === "code-signing"
        && (kind !== "analysis" || environment(job, "ANALYSIS_QUEUE") === "code-analysis")));
  }
}
