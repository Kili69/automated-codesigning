import { createHash } from "node:crypto";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { scannerVersionsSchema, type ScannerVersions } from "../scanner-models.js";
import type { CloudConfig } from "./config.js";
import { AdminConflictError } from "./access-policy.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { scannerResponseText, type ScannerRelease } from "./scanner-catalog.js";
import { scannerBuildContext, scannerImagePattern } from "./scanner-image.js";
import { ScannerUpdateUnconfirmedError, type ScannerBaseline, type ScannerUpdateBackend } from "./scanner-updates.js";
import { canonicalAdministrationValue as canonical } from "./administration-state.js";

const tagsSchema = z.record(z.string(), z.string());
const containerSchema = z.object({ image: z.string() }).passthrough();
const jobSchema = z.object({
  id: z.string(), tags: tagsSchema.nullable().optional(), identity: z.unknown(),
  properties: z.object({ provisioningState: z.string(), environmentId: z.string(),
    configuration: z.object({ triggerType: z.enum(["Schedule", "Event", "Manual"]) }).passthrough(),
    template: z.object({ containers: z.array(containerSchema).length(1) }).passthrough() }),
});
type Job = z.infer<typeof jobSchema>;
function guard(job: Job): string {
  const { image: _image, ...container } = job.properties.template.containers[0]!;
  return createHash("sha256").update(canonical({ identity: job.identity, environmentId: job.properties.environmentId,
    configuration: job.properties.configuration, template: { ...job.properties.template, containers: [container] },
    tags: Object.fromEntries(Object.entries(job.tags ?? {}).filter(([key]) => !key.startsWith("CodeSigningScanner"))) })).digest("hex");
}
function proof(job: Job): ScannerVersions | undefined {
  if (job.tags?.CodeSigningScannerProtocol !== "1" || job.tags.CodeSigningScannerImage !== job.properties.template.containers[0]!.image) return undefined;
  try { return scannerVersionsSchema.parse(JSON.parse(job.tags.CodeSigningScannerVersions ?? "null")); }
  catch { throw new AdministrationUnavailableError("Scanner-Versionsnachweis ist ungueltig. Worker-Update und Metadaten pruefen."); }
}
const matchesVersions = (left: ScannerVersions, right: ScannerVersions) => canonical(left) === canonical(right);
export class AzureScannerUpdates implements ScannerUpdateBackend {
  private readonly groupId: string;
  constructor(config: Pick<CloudConfig, "subscriptionId" | "resourceGroupName">,
    private readonly credential: TokenCredential, private readonly transport: typeof fetch = fetch) {
    this.groupId = `/subscriptions/${config.subscriptionId}/resourceGroups/${encodeURIComponent(config.resourceGroupName)}`;
  }
  private async arm(path: string, version: string, method = "GET", body?: unknown, uncertain = false) {
    if (!path.toLowerCase().startsWith(`${this.groupId.toLowerCase()}/`) && path !== this.groupId) throw new Error("Untrusted scanner resource scope.");
    const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: AbortSignal.timeout(10000) });
    if (!token) throw new AdministrationUnavailableError("Scanner-Update: Azure-Token fehlt.");
    try {
      const response = await this.transport(`https://management.azure.com${path}?api-version=${version}`, {
        method, headers: { Authorization: `Bearer ${token.token}`, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(10000), redirect: "error",
      });
      if (response.status === 404 && method === "GET") return { value: undefined, location: null };
      if (!response.ok) {
        await response.body?.cancel();
        if (uncertain && response.status >= 500) throw new ScannerUpdateUnconfirmedError("Azure hat die Updateanforderung nicht eindeutig bestaetigt.");
        throw new AdministrationUnavailableError(`Scanner-Update: Azure-Anforderung fehlgeschlagen (HTTP ${response.status}). Berechtigungen und Azure-Status pruefen.`);
      }
      const content = await scannerResponseText(response, 2_000_000);
      return { value: content ? JSON.parse(content) as unknown : undefined, location: response.headers.get("location") };
    } catch (error) {
      if (uncertain && !(error instanceof AdministrationUnavailableError)) {
        throw new ScannerUpdateUnconfirmedError("Azure-Updateanforderung nicht bestaetigt. Nicht blind wiederholen.");
      }
      throw error;
    }
  }
  private async ids() {
    const group = z.object({ tags: tagsSchema }).parse((await this.arm(this.groupId, "2021-04-01")).value);
    const owner = group.tags.CodeSigningOwner;
    const suffix = owner?.match(/^codesigning-([a-f0-9]{12})$/)?.[1];
    const base = group.tags.CodeSigningBaseName ?? "";
    if (!suffix || (base !== "" && !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(base)) || base.length > 30 || base.length === 1) {
      throw new AdministrationUnavailableError("Code-Signer-Installation nicht bestaetigt.");
    }
    return { owner, jobId: `${this.groupId}/providers/Microsoft.App/jobs/job-pssa-${base ? `${base}-` : ""}${suffix}`,
      signerId: `${this.groupId}/providers/Microsoft.App/jobs/job-signing-${base ? `${base}-` : ""}${suffix}`,
      registryId: `${this.groupId}/providers/Microsoft.ContainerRegistry/registries/cr${(base || "cs").replaceAll("-", "")}${suffix}` };
  }
  private async owned(base?: ScannerBaseline) {
    const ids = await this.ids();
    if (base && (base.jobId.toLowerCase() !== decodeURIComponent(ids.jobId).toLowerCase()
      || base.registryId.toLowerCase() !== decodeURIComponent(ids.registryId).toLowerCase())) throw new AdminConflictError("Scanner-Installation wurde inzwischen geaendert.");
    const job = jobSchema.parse((await this.arm(ids.jobId, "2025-01-01")).value);
    if (job.id.toLowerCase() !== decodeURIComponent(ids.jobId).toLowerCase() || job.tags?.CodeSigningOwner !== ids.owner) {
      throw new AdministrationUnavailableError("Analyse-Worker gehoert nicht eindeutig zu dieser Installation.");
    }
    return { ...ids, job };
  }
  private async permits(id: string, actions: string[]): Promise<boolean> {
    const result = z.object({ value: z.array(z.object({ actions: z.array(z.string()), notActions: z.array(z.string()) })),
      nextLink: z.string().nullable().optional() }).parse((await this.arm(`${id}/providers/Microsoft.Authorization/permissions`, "2022-04-01")).value);
    if (result.nextLink) throw new AdministrationUnavailableError("Scanner-Berechtigungen sind nicht vollstaendig bestaetigt.");
    const match = (pattern: string, action: string) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*")}$`, "i").test(action);
    return actions.every(action => result.value.some(permission =>
      permission.actions.some(pattern => match(pattern, action)) && !permission.notActions.some(pattern => match(pattern, action))));
  }
  private async foundation() {
    const owned = await this.owned();
    const image = owned.job.properties.template.containers[0]!.image;
    const registry = z.object({ id: z.string(), tags: tagsSchema, properties: z.object({ loginServer: z.string() }) })
      .parse((await this.arm(owned.registryId, "2023-07-01")).value);
    if (registry.id.toLowerCase() !== decodeURIComponent(owned.registryId).toLowerCase()
      || registry.tags.CodeSigningOwner !== owned.owner || !scannerImagePattern.test(image)
      || !image.startsWith(`${registry.properties.loginServer}/pssa-worker@sha256:`)) {
      throw new AdministrationUnavailableError("Unveraenderliches Analyse-Image oder zugehoerige Registry nicht bestaetigt.");
    }
    const versions = proof(owned.job);
    const signer = jobSchema.parse((await this.arm(owned.signerId, "2025-01-01")).value);
    const readerReady = signer.id.toLowerCase() === decodeURIComponent(owned.signerId).toLowerCase()
      && signer.tags?.CodeSigningOwner === owned.owner && signer.tags.CodeSigningScannerProtocol === "1"
      && signer.tags.CodeSigningScannerImage === signer.properties.template.containers[0]!.image
      && signer.properties.template.containers[0]!.image.startsWith(`${registry.properties.loginServer}/signer@sha256:`)
      && signer.properties.provisioningState === "Succeeded";
    return { ...owned, versions, readerReady, base: versions ? {
      jobId: owned.job.id, registryId: registry.id, image, versions, guard: guard(owned.job),
    } : null };
  }
  async read() {
    const installation = await this.foundation();
    let reason: string | null = null;
    if (!installation.base || !installation.readerReady) reason = "Zuerst Web, Signer und Analyse-Worker gemeinsam mit Update-Azure.ps1 aktualisieren. Scanner-Versionsnachweis fehlt.";
    else if (installation.job.properties.provisioningState !== "Succeeded") reason = "Analyse-Worker ist noch nicht erfolgreich bereitgestellt.";
    else {
      const permitted = await Promise.all([
        this.permits(installation.registryId, ["Microsoft.ContainerRegistry/registries/scheduleRun/action",
          "Microsoft.ContainerRegistry/registries/listBuildSourceUploadUrl/action"]),
        this.permits(installation.jobId, ["Microsoft.App/jobs/write",
          ...(installation.job.properties.configuration.triggerType === "Event" ? ["Microsoft.App/jobs/start/action"] : [])]),
      ]);
      if (!permitted.every(Boolean)) reason = "Web-Updates benoetigen die gesondert einzurichtenden, auf Registry und Analyse-Job begrenzten Azure-Berechtigungen.";
    }
    return { base: installation.base, canUpdate: reason === null, reason };
  }
  async versions(): Promise<ScannerVersions | undefined> {
    const installation = await this.foundation();
    if (!installation.job.tags?.CodeSigningScannerProtocol) return undefined;
    if (!installation.readerReady || installation.job.tags.CodeSigningScannerProtocol !== "1") {
      throw new AdministrationUnavailableError("Scanner-Versionsprotokoll der Analyse- und Signaturdienste nicht kompatibel. Gemeinsames Update abschliessen.");
    }
    if (!installation.versions || installation.job.properties.provisioningState !== "Succeeded") {
      throw new AdministrationUnavailableError("Scanner-Versionsnachweis waehrend eines Worker-Rollouts nicht bestaetigt. Check-in spaeter erneut versuchen.");
    }
    return installation.versions;
  }
  async build(base: ScannerBaseline, release: ScannerRelease, id: string): Promise<string> {
    const current = await this.read();
    if (!current.canUpdate || !current.base || canonical(current.base) !== canonical(base)) throw new AdminConflictError("Scanner-Updategrundlage oder Berechtigungen wurden geaendert.");
    const source = z.object({ relativePath: z.string().regex(/^(?:tasks-source|source)\/[A-Za-z0-9/_.:+-]{1,400}\.tar\.gz$/), uploadUrl: z.url() })
      .parse((await this.arm(`${base.registryId}/listBuildSourceUploadUrl`, "2019-04-01", "POST", {})).value);
    const url = new URL(source.uploadUrl);
    if (source.relativePath.split("/").includes("..") || url.protocol !== "https:" || url.port || url.username || url.password
      || !/^[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(url.hostname)
      || !url.pathname.endsWith(`/${source.relativePath}`) || !url.searchParams.get("sig")) throw new AdministrationUnavailableError("ACR-Buildquelle ist nicht vertrauenswuerdig.");
    const archive = scannerBuildContext(base.image, release.scanner, release, base.versions);
    const upload = await this.transport(url, { method: "PUT", headers: { "x-ms-blob-type": "BlockBlob", "Content-Type": "application/octet-stream" },
      body: Uint8Array.from(archive), signal: AbortSignal.timeout(15000), redirect: "error" });
    await upload.body?.cancel();
    if (!upload.ok) throw new AdministrationUnavailableError(`ACR-Buildquelle konnte nicht hochgeladen werden (HTTP ${upload.status}).`);
    const repository = base.image.slice(base.image.indexOf("/") + 1, base.image.indexOf("@"));
    const result = await this.arm(`${base.registryId}/scheduleRun`, "2019-04-01", "POST", {
      type: "DockerBuildRequest", dockerFilePath: "Dockerfile", sourceLocation: source.relativePath,
      platform: { os: "Linux", architecture: "amd64" }, imageNames: [`${repository}:scanner-${z.uuid().parse(id)}`],
      isPushEnabled: true, isArchiveEnabled: false, noCache: false, timeout: 3600, agentConfiguration: { cpu: 2 },
      credentials: { sourceRegistry: { loginMode: "Default" } },
    }, true);
    const run = z.object({ name: z.string().regex(/^[a-zA-Z0-9-]{1,128}$/) }).safeParse(result.value);
    if (run.success) return run.data.name;
    if (result.location) {
      const location = new URL(result.location, "https://management.azure.com");
      const expected = `https://management.azure.com${base.registryId}/runs/`;
      if (location.href.startsWith(expected) && /^[a-zA-Z0-9-]{1,128}$/.test(location.pathname.split("/").at(-1)!)) return location.pathname.split("/").at(-1)!;
    }
    throw new ScannerUpdateUnconfirmedError("ACR hat den Build moeglicherweise angenommen, aber keine eindeutige Run-ID geliefert.");
  }
  async poll(base: ScannerBaseline, runId: string, id: string) {
    await this.owned(base);
    const run = z.object({ name: z.literal(runId), properties: z.object({ status: z.enum(["Queued", "Started", "Running", "Succeeded", "Failed", "Canceled", "Error", "Timeout"]),
      outputImages: z.array(z.object({ registry: z.string(), repository: z.string(), tag: z.string(), digest: z.string() })).optional() }) })
      .parse((await this.arm(`${base.registryId}/runs/${encodeURIComponent(runId)}`, "2019-04-01")).value);
    if (["Queued", "Started", "Running"].includes(run.properties.status)) return { state: "pending" as const };
    if (run.properties.status !== "Succeeded") return { state: "failed" as const };
    const outputs = run.properties.outputImages ?? [];
    const output = outputs.length === 1 ? outputs[0] : undefined;
    const image = output ? `${output.registry}/${output.repository}@${output.digest}` : "";
    if (!output || output.tag !== `scanner-${id}` || !scannerImagePattern.test(image)
      || image.split("@")[0] !== base.image.split("@")[0]) throw new ScannerUpdateUnconfirmedError("ACR-Ausgabeimage konnte nicht eindeutig bestaetigt werden.");
    return { state: "succeeded" as const, image };
  }
  async activate(base: ScannerBaseline, image: string, _versions: ScannerVersions) {
    const { job } = await this.owned(base);
    if (guard(job) !== base.guard || job.properties.template.containers[0]!.image !== base.image
      || !scannerImagePattern.test(image) || image.split("@")[0] !== base.image.split("@")[0]) {
      throw new AdminConflictError("Analyse-Worker wurde parallel geaendert. Kein automatisches Ueberschreiben.");
    }
    await this.arm(base.jobId, "2025-01-01", "PATCH", { properties: {
      template: { ...job.properties.template, containers: [{ ...job.properties.template.containers[0]!, image }] },
    } }, true);
  }
  async verify(base: ScannerBaseline, image: string, versions: ScannerVersions, since?: string) {
    const { job } = await this.owned(base);
    if (guard(job) !== base.guard) return "conflict" as const;
    const actual = job.properties.template.containers[0]!.image;
    if (actual !== image) return actual === base.image ? "pending" as const : "conflict" as const;
    if (["Failed", "Canceled"].includes(job.properties.provisioningState)) return "failed" as const;
    if (job.properties.provisioningState !== "Succeeded") return "pending" as const;
    if (!since) return proof(job) && matchesVersions(proof(job)!, versions) ? "succeeded" as const : "conflict" as const;
    const runs = z.object({ value: z.array(z.object({ properties: z.object({
      status: z.string(), startTime: z.string().optional(), template: z.object({ containers: z.array(z.object({ image: z.string() })) }).optional(),
    }) })) }).parse((await this.arm(`${base.jobId}/executions`, "2025-01-01")).value);
    const fresh = runs.value.filter(run => run.properties.template?.containers[0]?.image === image
      && Date.parse(run.properties.startTime ?? "") >= Date.parse(since) - 5000)
      .sort((a, b) => Date.parse(b.properties.startTime!) - Date.parse(a.properties.startTime!));
    if (fresh.some(run => run.properties.status === "Succeeded")) return "succeeded" as const;
    if (fresh.some(run => run.properties.status === "Failed")) return "failed" as const;
    return "pending" as const;
  }
  async startVerification(base: ScannerBaseline, image: string, beforeStart: () => Promise<void>) {
    const { job } = await this.owned(base);
    const actual = job.properties.template.containers[0]!.image;
    if (guard(job) !== base.guard || (actual !== image && actual !== base.image)) {
      throw new AdminConflictError("Worker wurde vor dem Prueflauf geaendert. Kein automatischer Start.");
    }
    if (job.properties.configuration.triggerType !== "Event") return;
    if (actual !== image || job.properties.provisioningState !== "Succeeded") return;
    await beforeStart();
    await this.arm(`${base.jobId}/start`, "2025-01-01", "POST", {}, true);
  }
  async publish(base: ScannerBaseline, image: string, versions: ScannerVersions) {
    const { job } = await this.owned(base);
    if (guard(job) !== base.guard || job.properties.template.containers[0]!.image !== image || job.properties.provisioningState !== "Succeeded") {
      throw new ScannerUpdateUnconfirmedError("Verifizierter Worker wurde vor dem Versionsnachweis geaendert.");
    }
    const expected = scannerVersionsSchema.parse(versions);
    const existing = proof(job);
    if (!existing || !matchesVersions(existing, expected)) {
      await this.arm(base.jobId, "2025-01-01", "PATCH", { tags: { ...job.tags, CodeSigningScannerProtocol: "1",
        CodeSigningScannerImage: image, CodeSigningScannerVersions: JSON.stringify(expected) } }, true);
    }
    const actual = await this.owned(base);
    const confirmed = proof(actual.job);
    if (guard(actual.job) !== base.guard || actual.job.properties.template.containers[0]!.image !== image
      || !confirmed || !matchesVersions(confirmed, expected)) {
      throw new ScannerUpdateUnconfirmedError("Scanner-Versionsnachweis noch nicht bestaetigt.");
    }
  }
}
