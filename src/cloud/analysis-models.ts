import type { TokenCredential } from "@azure/identity";
import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { z } from "zod";
import { logOperational } from "../operations.js";
import { analysisCatalogIdSchema, analysisDeploymentSchema, analysisModelsSchema, analysisModelSkuSchema, modelCapacityOptionsSchema, type AnalysisModelProvision, type AnalysisModels } from "../admin-models.js";
import type { CloudConfig } from "./config.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { FoundryAnalyzer } from "./foundry.js";
import { PilotInputError } from "./service.js";
import { AdminConflictError } from "./access-policy.js";

export interface AnalysisModelsSource {
  readonly defaultDeployment: string;
  list(): Promise<AnalysisModels>;
  validate(deployment: string): Promise<void>;
  deploy?(catalogId: string, selection: Pick<AnalysisModelProvision, "sku" | "capacity">): Promise<string>;
  setCapacity?(deployment: string, capacity: number, expectedCapacity: number, verify?: () => Promise<void>): Promise<void>;
}
const deploymentSchema = z.object({
    name: analysisDeploymentSchema,
    properties: z.object({
      provisioningState: z.string(),
      model: z.object({ name: z.string().min(1).max(256), version: z.string().min(1).max(256), format: z.string() }),
    }),
    sku: z.object({ name: z.string(), capacity: z.number() }).optional(),
});
const pageSchema = z.object({
  value: z.array(z.unknown()).max(1000),
  nextLink: z.url().nullable().optional(),
});
const modelSchema = z.object({
  name: z.string().min(1).max(256), version: z.string().min(1).max(256), format: z.string().min(1).max(256),
  lifecycleStatus: z.string().nullish(), capabilities: z.record(z.string(), z.string()).nullish(),
  skus: z.array(z.object({
    name: z.string(), usageName: z.string().nullish(), deprecationDate: z.string().nullish(),
    capacity: z.object({
      default: z.number().nullish(), minimum: z.number().nullish(), maximum: z.number().nullish(),
      step: z.number().nullish(), allowedValues: z.array(z.number()).nullish(),
    }).nullish(),
  })).nullish(),
});
const usageSchema = z.object({
  name: z.object({ value: z.string() }), currentValue: z.number().nonnegative(), limit: z.number().nonnegative(),
});
const digest = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 24);
type CapacityOptions = z.infer<typeof modelCapacityOptionsSchema>;
function capacityOptions(capacity: NonNullable<NonNullable<z.infer<typeof modelSchema>["skus"]>[number]["capacity"]>, free: number): CapacityOptions | undefined {
  const maximum = Math.floor(Math.min(capacity.maximum ?? free, free));
  const minimum = capacity.minimum ?? 1;
  const value = modelCapacityOptionsSchema.safeParse({ minimum, maximum,
    ...(capacity.step == null ? {} : { step: capacity.step }),
    ...(capacity.allowedValues == null ? {} : { allowedValues: capacity.allowedValues.filter(value => value >= minimum && value <= maximum) }) });
  return value.success && minimum <= maximum ? value.data : undefined;
}
function validCapacity(value: number, options?: CapacityOptions): boolean {
  return !!options && Number.isSafeInteger(value) && value >= options.minimum && value <= options.maximum
    && (!options.step || (value - options.minimum) % options.step === 0)
    && (!options.allowedValues || options.allowedValues.includes(value));
}

export class AzureAnalysisModels implements AnalysisModelsSource {
  readonly defaultDeployment: string;
  private readonly url: URL;
  private readonly accountUrl: URL;
  constructor(private readonly config: CloudConfig, private readonly credential: TokenCredential,
    private readonly send: typeof fetch = fetch) {
    this.defaultDeployment = config.deployment;
    const account = new URL(config.foundryEndpoint).hostname.split(".")[0]!;
    this.url = new URL(`https://management.azure.com/subscriptions/${config.subscriptionId}/resourceGroups/${config.resourceGroupName}/providers/Microsoft.CognitiveServices/accounts/${account}/deployments`);
    this.url.searchParams.set("api-version", "2024-10-01");
    this.accountUrl = new URL(this.url);
    this.accountUrl.pathname = this.accountUrl.pathname.replace(/\/deployments$/, "");
  }
  private async pages(url: URL, token: string, signal: AbortSignal, maximum: number): Promise<unknown[]> {
    let next: URL | undefined = url;
    const visited = new Set<string>();
    const values: unknown[] = [];
    while (next) {
      if (visited.has(next.href) || visited.size >= 20) throw new Error("Modellliste zyklisch oder zu gross.");
      visited.add(next.href);
      const response = await this.send(next, { signal, redirect: "error", headers: { Authorization: `Bearer ${token}` } });
      if (!response.ok) throw new Error(`Modellkatalog/Quota nicht lesbar (HTTP ${response.status}).`);
      const page = pageSchema.parse(await response.json());
      values.push(...page.value);
      if (values.length > maximum) throw new Error("Modellliste zu gross.");
      next = page.nextLink ? new URL(page.nextLink) : undefined;
      if (next && (next.origin !== url.origin || next.pathname.toLowerCase() !== url.pathname.toLowerCase()
        || next.username || next.password || next.hash || next.searchParams.get("api-version") !== "2024-10-01")) {
        throw new Error("Ungueltiger Modell-Paginierungslink.");
      }
    }
    return values;
  }
  async list(): Promise<AnalysisModels> {
    try {
      const signal = AbortSignal.timeout(30000);
      const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: signal });
      if (!token) throw new Error("Managed-Identity-Token fehlt.");
      const accountResponse = await this.send(this.accountUrl, { signal, redirect: "error",
        headers: { Authorization: `Bearer ${token.token}` } });
      if (!accountResponse.ok) throw new Error(`Foundry-Konto nicht lesbar (HTTP ${accountResponse.status}).`);
      const account = z.object({ location: z.string().regex(/^[a-z0-9]+$/) }).parse(await accountResponse.json());
      const modelsUrl = new URL(this.accountUrl); modelsUrl.pathname += "/models";
      const quotaUrl = new URL(`https://management.azure.com/subscriptions/${this.config.subscriptionId}/providers/Microsoft.CognitiveServices/locations/${account.location}/usages?api-version=2024-10-01`);
      const [rawDeployments, rawModels, rawQuota] = await Promise.all([
        this.pages(this.url, token.token, signal, 200), this.pages(modelsUrl, token.token, signal, 1000),
        this.pages(quotaUrl, token.token, signal, 10000),
      ]);
      const parsedDeployments = z.array(deploymentSchema).parse(rawDeployments);
      const parsedModels = z.array(modelSchema).parse(rawModels);
      const usages = z.array(usageSchema).parse(rawQuota);
      if (new Set(usages.map(value => value.name.value)).size !== usages.length) throw new Error("Quota widerspruechlich.");
      const quota = new Map(usages.map(value => [value.name.value, value.limit - value.currentValue]));
      const deployments = parsedDeployments.map(({ name, properties, sku }) => {
        const supportedSku = analysisModelSkuSchema.safeParse(sku?.name);
        const model = parsedModels.find(model => model.name === properties.model.name && model.version === properties.model.version && model.format === properties.model.format);
        const skus = model?.skus?.filter(value => value.name === sku?.name && !value.usageName?.toLowerCase().includes("finetune"));
        const metadata = skus?.length === 1 ? skus[0] : undefined;
        const free = metadata?.usageName ? quota.get(metadata.usageName) : undefined;
        const options = metadata?.capacity && free !== undefined && sku ? capacityOptions(metadata.capacity, free + sku.capacity) : undefined;
        return { deployment: name, model: properties.model.name, version: properties.model.version,
          available: properties.provisioningState === "Succeeded",
          ...(supportedSku.success && sku && Number.isSafeInteger(sku.capacity) && sku.capacity > 0
            ? { sku: supportedSku.data, capacity: sku.capacity, ...(options ? { capacityOptions: options } : {}) } : {}),
        };
      });
      if (new Set(deployments.map(value => value.deployment)).size !== deployments.length) {
        throw new Error("Modelldeployments widerspruechlich.");
      }
      const catalog = parsedModels.map(model => {
        const id = `catalog-${digest([model.format, model.name, model.version])}`;
        const base = { id, model: model.name, version: model.version, format: model.format };
        const unavailable = (reason: string) => ({ ...base, sku: null, capacity: null, available: false, reason });
        if (model.capabilities?.chatCompletion !== "true") return unavailable("Kein Chat-Completions-Modell.");
        if (model.lifecycleStatus === "Deprecated") return unavailable("Modellversion ist abgelaufen.");
        const preferred = this.config.allowGlobalModels ? ["DataZoneStandard", "Standard", "GlobalStandard"] : ["DataZoneStandard", "Standard"];
        for (const skuName of preferred) {
          const sku = model.skus?.find(value => value.name === skuName && !value.usageName?.toLowerCase().includes("finetune"));
          if (!sku || !sku.usageName || sku.deprecationDate && Date.parse(sku.deprecationDate) <= Date.now()) continue;
          const capacity = sku.capacity?.default;
          if (!capacity || !Number.isSafeInteger(capacity) || capacity < 1
            || capacity < (sku.capacity?.minimum ?? 1) || capacity > (sku.capacity?.maximum ?? Infinity)
            || sku.capacity?.step && (capacity - (sku.capacity.minimum ?? 0)) % sku.capacity.step !== 0
            || sku.capacity?.allowedValues && !sku.capacity.allowedValues.includes(capacity)) continue;
          if ((quota.get(sku.usageName) ?? -1) < capacity) continue;
          const options = sku.capacity ? capacityOptions(sku.capacity, quota.get(sku.usageName) ?? 0) : undefined;
          return { ...base, sku: skuName, capacity, available: true, ...(options ? { capacityOptions: options } : {}) };
        }
        return unavailable("Keine freigegebene Standard-SKU mit bestaetigter Kapazitaet und freier Quota.");
      });
      if (new Set(catalog.map(value => value.id)).size !== catalog.length) throw new Error("Modellkatalog widerspruechlich.");
      return analysisModelsSchema.parse({ defaultDeployment: this.defaultDeployment, deployments, catalog });
    } catch (error) {
      logOperational("web.requestFailed", {}, error);
      throw new AdministrationUnavailableError("Modellkatalog/Quota nicht verfuegbar. Foundry-Reader, Cognitive Services Usages Reader und Verbindung pruefen.");
    }
  }
  async validate(value: string): Promise<void> {
    const deployment = analysisDeploymentSchema.parse(value);
    const catalog = await this.list();
    if (!catalog.deployments.some(model => model.deployment === deployment && model.available)) {
      throw new PilotInputError("Nur vorhandene, bereitgestellte Deployments dieses Foundry-Kontos sind erlaubt.");
    }
    try {
      await new FoundryAnalyzer({ ...this.config, deployment }, this.credential, this.send).review("model-probe.py", "0");
    } catch (error) {
      logOperational("web.requestFailed", {}, error);
      throw new PilotInputError("Analysemodell nicht gespeichert: Testanfrage mit Structured Outputs fehlgeschlagen. Modell, Berechtigungen und Kontingent pruefen.");
    }
  }
    async deploy(value: string, selection: Pick<AnalysisModelProvision, "sku" | "capacity">): Promise<string> {
      const id = analysisCatalogIdSchema.parse(value);
      const catalog = await this.list();
      const model = catalog.catalog?.find(item => item.id === id);
      if (!model?.available || !model.sku || !model.capacity) throw new PilotInputError(model?.reason ?? "Modell nicht im freigegebenen Katalog.");
      if (model.sku !== selection.sku || !validCapacity(selection.capacity, model.capacityOptions)) {
        throw new PilotInputError("SKU/Kapazitaet hat sich geaendert. Katalog neu laden und Kosten/Datenzone erneut bestaetigen.");
      }
      const spec = { format: model.format, name: model.model, version: model.version };
      const sku = { name: model.sku, capacity: selection.capacity };
      const deployment = `analysis-${randomUUID().replaceAll("-", "")}`;
      const url = new URL(this.accountUrl); url.pathname += `/deployments/${deployment}`;
      const signal = AbortSignal.timeout(60000);
      const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: signal });
      if (!token) throw new AdministrationUnavailableError("Managed-Identity-Token fuer Modellbereitstellung fehlt.");
      const headers = { Authorization: `Bearer ${token.token}` };
      const matches = (resource: unknown) => {
        const current = deploymentSchema.parse(resource);
        if (current.name !== deployment || current.properties.model.name !== spec.name
          || current.properties.model.version !== spec.version || current.properties.model.format !== spec.format
          || current.sku?.name !== sku.name || current.sku.capacity !== sku.capacity) {
          throw new PilotInputError("Deploymentname ist bereits anders belegt; kein vorhandenes Modell wird ueberschrieben.");
        }
        return current.properties.provisioningState;
      };
      try {
        let response = await this.send(url, { signal, redirect: "error", headers });
        if (response.status === 404) {
          response = await this.send(url, { method: "PUT", signal, redirect: "error",
            headers: { ...headers, "Content-Type": "application/json", "If-None-Match": "*" },
            body: JSON.stringify({ sku, properties: { model: spec, versionUpgradeOption: "NoAutoUpgrade" } }) });
          if (!response.ok && response.status !== 412) throw new Error(`Azure-Modellbereitstellung fehlgeschlagen (HTTP ${response.status}). Quota, Berechtigungen oder Modellbedingungen pruefen.`);
          response = await this.send(url, { signal, redirect: "error", headers });
        }
        for (;;) {
          if (!response.ok) throw new Error(`Deploymentstatus nicht lesbar (HTTP ${response.status}).`);
          const state = matches(await response.json());
          if (state === "Succeeded") break;
          if (state === "Failed" || state === "Canceled") throw new Error(`Azure-Modellbereitstellung ${state}.`);
          await delay(3000, undefined, { signal });
          response = await this.send(url, { signal, redirect: "error", headers });
        }
        await this.validate(deployment);
        return deployment;
      } catch (error) {
        logOperational("web.requestFailed", {}, error);
        if (error instanceof PilotInputError) throw error;
        throw new AdministrationUnavailableError(`Modellbereitstellung nicht bestaetigt; Auswahl unveraendert. ${error instanceof Error ? error.message : "Status in Azure pruefen."} Nicht blind wiederholen.`);
    }
  }
    async setCapacity(value: string, capacity: number, expectedCapacity: number, verify?: () => Promise<void>): Promise<void> {
      const deployment = analysisDeploymentSchema.parse(value);
      const catalog = await this.list();
      const selected = catalog.deployments.find(item => item.deployment === deployment);
      if (!selected?.available || !selected.sku || !validCapacity(capacity, selected.capacityOptions)) {
        throw new PilotInputError("Kapazitaet liegt ausserhalb der erlaubten Azure-Grenzen oder freien Quota.");
      }
      if (selected.capacity !== expectedCapacity) throw new AdminConflictError("Modellkapazitaet wurde inzwischen geaendert. Neu laden.");
      if (capacity === expectedCapacity) return;
      const url = new URL(this.url); url.pathname += `/${deployment}`;
      const signal = AbortSignal.timeout(60000);
      const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: signal });
      if (!token) throw new AdministrationUnavailableError("Managed-Identity-Token fuer Kapazitaetsaenderung fehlt.");
      const headers = { Authorization: `Bearer ${token.token}` };
      try {
        let response = await this.send(url, { signal, redirect: "error", headers });
        if (!response.ok) throw new Error(`Deployment nicht lesbar (HTTP ${response.status}).`);
        const etag = response.headers.get("etag");
        const current = deploymentSchema.parse(await response.json());
        const matches = (resource: z.infer<typeof deploymentSchema>, expected: number) => resource.name === deployment
          && resource.properties.model.name === selected.model && resource.properties.model.version === selected.version
          && resource.properties.model.format === current.properties.model.format
          && resource.sku?.name === selected.sku && resource.sku?.capacity === expected;
        if (!matches(current, expectedCapacity) || current.properties.provisioningState !== "Succeeded") {
          throw new AdminConflictError("Deployment wurde inzwischen geaendert. Neu laden.");
        }
        await verify?.();
        response = await this.send(url, { method: "PATCH", signal, redirect: "error",
          headers: { ...headers, "Content-Type": "application/json", ...(etag ? { "If-Match": etag } : {}) },
          body: JSON.stringify({ sku: { name: selected.sku, capacity } }) });
        if (response.status === 412) throw new AdminConflictError("Deployment wurde parallel geaendert. Neu laden.");
        if (!response.ok) throw new Error(`Kapazitaetsaenderung abgelehnt (HTTP ${response.status}).`);
        for (;;) {
          await verify?.();
          response = await this.send(url, { signal, redirect: "error", headers });
          if (!response.ok) throw new Error(`Deploymentstatus nicht lesbar (HTTP ${response.status}).`);
          const actual = deploymentSchema.parse(await response.json());
          if (actual.properties.provisioningState === "Succeeded") {
            if (!matches(actual, capacity)) throw new Error("Azure hat die angeforderte Kapazitaet nicht bestaetigt.");
            return;
          }
          if (["Failed", "Canceled"].includes(actual.properties.provisioningState)) throw new Error("Azure-Kapazitaetsaenderung fehlgeschlagen.");
          await delay(3000, undefined, { signal });
        }
      } catch (error) {
        if (error instanceof AdminConflictError) throw error;
        logOperational("web.requestFailed", {}, error);
        throw new AdministrationUnavailableError("Kapazitaetsaenderung nicht bestaetigt. Azure-Status vor erneutem Versuch pruefen.");
      }
  }
}
