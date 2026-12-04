import { randomUUID } from "node:crypto";
import { BlobServiceClient, RestError, type BlockBlobClient } from "@azure/storage-blob";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { accessGroupsSchema, groupSchema, storedAccessGroupsSchema, type AccessGroups } from "../admin-models.js";
import { vaultCertificateName } from "./certificate-names.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { AuthenticationUnavailableError, type CloudActor } from "./auth.js";
import { PilotInputError } from "./service.js";
import type { WorkerEventSink } from "../workers/events.js";

export class PolicyUnavailableError extends AuthenticationUnavailableError {}
export class AdminConflictError extends Error {}
export const policySchema = z.object({
  revision: z.uuid(), groups: storedAccessGroupsSchema, updatedAt: z.iso.datetime(),
  actor: z.object({ tenantId: z.uuid(), objectId: z.uuid() }).strict(),
}).strict();
export interface PolicySnapshot { revision: string; groups: AccessGroups; updatedAt: string | null; warning?: string | null }
export interface AccessPolicyReader { read(): Promise<PolicySnapshot> }
export interface AccessPolicyRepository extends AccessPolicyReader {
  save(expectedRevision: string, groups: AccessGroups, actor: CloudActor): Promise<PolicySnapshot>;
}
export interface CertificateOperationLock {
  withCertificateLock<T>(name: string, operation: (verify: () => Promise<void>) => Promise<T>): Promise<T>;
}
const absent = (error: unknown) => error instanceof RestError && error.statusCode === 404 && error.code === "BlobNotFound";
function lockFailure(error: unknown): never {
  if (error instanceof RestError) throw new AdministrationUnavailableError(
    `Zertifikatssperre im Konfigurationsspeicher fehlgeschlagen (HTTP ${error.statusCode ?? "unbekannt"}, Azure-Code ${error.code ?? "unbekannt"}). Speicherberechtigungen und privates Netzwerk pruefen; Status neu laden.`);
  throw error;
}

export class BlobAccessPolicy implements AccessPolicyRepository {
  workerEvents: WorkerEventSink | undefined;
  private readonly container;
  constructor(account: string, credential: TokenCredential, private readonly initial: AccessGroups,
    client = new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential, { retryOptions: { maxTries: 1 } })) {
    this.container = client.getContainerClient("configuration");
  }
  private async download(blob: BlockBlobClient) {
    const result = await blob.download(0, undefined, { abortSignal: AbortSignal.timeout(10000) });
    if (!result.etag || !result.readableStreamBody || (result.contentLength ?? Infinity) > 32768) throw new Error("Ungueltige Konfigurationsdatei.");
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of result.readableStreamBody) {
      const bytes = Buffer.from(chunk); size += bytes.length;
      if (size > 32768) throw new Error("Konfiguration zu gross.");
      chunks.push(bytes);
    }
    if (size !== result.contentLength) throw new Error("Konfiguration unvollstaendig.");
    return { bytes: Buffer.concat(chunks), etag: result.etag };
  }
  // The initialized marker distinguishes first use from lost configuration.
  // Falling back to bootstrap groups after deletion could restore revoked access.
  private async current() {
    let result;
    try {
      result = await this.download(this.container.getBlockBlobClient("access-groups.json"));
    } catch (error) {
      if (!absent(error)) throw error;
      const missing = await this.container.getBlockBlobClient("access-initialized").exists({ abortSignal: AbortSignal.timeout(10000) });
      if (missing) console.error("Initialisierte Berechtigungskonfiguration fehlt; betroffene Gruppenrechte bleiben gesperrt.");
      return { policy: undefined, etag: undefined, missing };
    }
    const policy = policySchema.parse(JSON.parse(result.bytes.toString("utf8")));
    const history = await this.download(this.container.getBlockBlobClient(`access-history/${policy.revision}.json`));
    if (!history.bytes.equals(result.bytes)) throw new Error("Konfiguration stimmt nicht mit ihrer Revision ueberein.");
    return { policy, etag: result.etag, missing: false };
  }
  async read(): Promise<PolicySnapshot> {
    try {
      const value = await this.current();
      const initial = accessGroupsSchema.parse(this.initial);
      return value.policy ? { revision: value.policy.revision, updatedAt: value.policy.updatedAt,
          groups: { ...value.policy.groups, approver: value.policy.groups.approver ?? initial.approver } }
        : value.missing ? { revision: "missing", groups: { requestor: [], approver: [], auditor: [] }, updatedAt: null,
          warning: "Konfiguration fehlt trotz Initialisierung. Code-Signing Requestor, Approver und Auditor gesperrt. Gruppen explizit neu speichern." }
        : { revision: "bootstrap", groups: initial, updatedAt: null };
    } catch (cause) {
      console.error("Berechtigungskonfiguration nicht verfuegbar.");
      throw new PolicyUnavailableError("Berechtigungskonfiguration kann nicht verifiziert werden.", { cause });
    }
  }
  /**
   * Store immutable revision bytes before the conditional current-pointer write.
   * Revision and ETag checks reject stale editors; an orphan revision is not active policy.
   */
  async save(expectedRevision: string, groups: AccessGroups, actor: CloudActor): Promise<PolicySnapshot> {
    const current = await this.current();
    if ((current.policy?.revision ?? (current.missing ? "missing" : "bootstrap")) !== expectedRevision) throw new AdminConflictError("Gruppen wurden inzwischen geaendert. Neu laden.");
    const policy = policySchema.parse({ revision: randomUUID(), groups: accessGroupsSchema.parse(groups), updatedAt: new Date().toISOString(),
      actor: { tenantId: actor.tenantId, objectId: actor.objectId } });
    const options = { abortSignal: AbortSignal.timeout(10000), conditions: { ifNoneMatch: "*" } };
    try { await this.container.getBlockBlobClient("access-initialized").uploadData(Buffer.from("1"), options); }
    catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412
        || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
    const bytes = Buffer.from(JSON.stringify(policy));
    await this.container.getBlockBlobClient(`access-history/${policy.revision}.json`).uploadData(bytes, options);
    const publish = await this.workerEvents?.prepare("signing-reconcile", policy.revision);
    try {
      await this.container.getBlockBlobClient("access-groups.json").uploadData(bytes, {
        abortSignal: AbortSignal.timeout(10000),
        conditions: current.policy ? { ifMatch: current.etag } : { ifNoneMatch: "*" },
        blobHTTPHeaders: { blobContentType: "application/json" },
      });
    } catch (error) {
      if (error instanceof RestError && error.statusCode === 412) throw new AdminConflictError("Parallel gespeicherte Gruppen. Neu laden.");
      throw error;
    }
    await publish?.();
    return { revision: policy.revision, groups: accessGroupsSchema.parse(policy.groups), updatedAt: policy.updatedAt };
  }
  async withCertificateLock<T>(name: string, operation: (verify: () => Promise<void>) => Promise<T>): Promise<T> {
    const blob = this.container.getBlockBlobClient(`certificate-locks/${vaultCertificateName(name)}`);
    try { await blob.uploadData(Buffer.alloc(0), { conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412
        || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) lockFailure(error);
    }
    const lease = blob.getBlobLeaseClient();
    try { await lease.acquireLease(60, { abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (error instanceof RestError && error.statusCode === 409 && error.code === "LeaseAlreadyPresent") {
        throw new AdminConflictError("Fuer dieses Zertifikat laeuft bereits ein Vorgang. Status neu laden.");
      }
      lockFailure(error);
    }
    try {
      return await operation(async () => {
        try { await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) }); }
        catch (error) { lockFailure(error); }
      });
    } finally {
      try { await lease.releaseLease({ abortSignal: AbortSignal.timeout(10000) }); }
      catch (error) {
        if (!(error instanceof RestError && error.statusCode === 409)) lockFailure(error);
        console.warn("Zertifikatssperre nicht mehr gehalten. Status vor erneutem Versuch pruefen.");
      }
    }
  }
}

export class EntraGroupDirectory {
  constructor(private readonly credential: TokenCredential, private readonly send: typeof fetch = fetch) {}
  private async request(url: URL) {
    const signal = AbortSignal.timeout(10000);
    const token = await this.credential.getToken("https://graph.microsoft.com/.default", { abortSignal: signal });
    if (!token) throw new Error("Gruppenverzeichnis nicht verfuegbar.");
    return this.send(url, { signal, redirect: "error", headers: { Authorization: `Bearer ${token.token}` } });
  }
  async search(value: string) {
    const query = z.string().trim().min(2).max(256).regex(/^[^\p{Cc}]+$/u).parse(value);
    if (z.uuid().safeParse(query).success) {
      const group = await this.get(query);
      return { groups: group.available ? [group] : [], more: false };
    }
    const url = new URL("https://graph.microsoft.com/v1.0/groups");
    url.searchParams.set("$select", "id,displayName,securityEnabled,visibility");
    url.searchParams.set("$filter", `securityEnabled eq true and startswith(displayName,'${query.replaceAll("'", "''")}')`);
    url.searchParams.set("$top", "21");
    const response = await this.request(url);
    if (!response.ok) throw new AdministrationUnavailableError(`Gruppensuche nicht verfuegbar (HTTP ${response.status}).`);
    const result = z.object({ value: z.array(z.object({ id: z.uuid(), displayName: z.string().min(1).max(256),
      securityEnabled: z.boolean(), visibility: z.string().nullable() })).max(21), "@odata.nextLink": z.string().optional() }).parse(await response.json());
    return { groups: result.value.filter(group => group.securityEnabled && group.visibility !== "HiddenMembership").slice(0, 20)
      .map(group => groupSchema.parse({ id: group.id.toLowerCase(), displayName: group.displayName, available: true })),
    more: Boolean(result["@odata.nextLink"]) || result.value.length > 20 };
  }
  async get(value: string) {
    const id = z.uuid().parse(value).toLowerCase();
    const url = new URL(`https://graph.microsoft.com/v1.0/groups/${id}`);
    url.searchParams.set("$select", "id,displayName,securityEnabled,visibility");
    const response = await this.request(url);
    if (response.status === 404) return groupSchema.parse({ id, displayName: "Nicht mehr auffindbar", available: false });
    if (!response.ok) throw new Error(`Gruppenverzeichnis nicht verfuegbar (HTTP ${response.status}).`);
    const group = z.object({ id: z.uuid(), displayName: z.string().min(1).max(256),
      securityEnabled: z.boolean(), visibility: z.string().nullable() }).parse(await response.json());
    if (group.id.toLowerCase() !== id || !group.securityEnabled || group.visibility === "HiddenMembership") {
      throw new PilotInputError("Nur sichtbare Entra-Sicherheitsgruppen dieses Tenants sind zulaessig.");
    }
    return groupSchema.parse({ id, displayName: group.displayName, available: true });
  }
}
