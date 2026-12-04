import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { auditRetentionSchema, retentionDaysSchema, type AuditRetention } from "../admin-models.js";
import type { CloudConfig } from "./config.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { AdminConflictError } from "./access-policy.js";

export interface AuditRetentionSource {
  readonly costAnalysisUrl: string;
  read(): Promise<AuditRetention>;
  activate(days: number, expectedETag: string | null): Promise<AuditRetention>;
}

const policySchema = z.object({
  etag: z.string().min(1).max(256),
  properties: z.object({ state: z.enum(["Unlocked", "Locked"]), immutabilityPeriodSinceCreationInDays: retentionDaysSchema }),
});
const deletedPolicySchema = z.object({
  etag: z.literal(""),
  properties: z.object({ state: z.literal("Deleted"), immutabilityPeriodSinceCreationInDays: z.literal(0) }),
});

export class AzureAuditRetention implements AuditRetentionSource {
  readonly costAnalysisUrl: string;
  private readonly container: string;
  constructor(config: Pick<CloudConfig, "subscriptionId" | "resourceGroupName" | "storageAccount">,
    private readonly credential: TokenCredential, private readonly send: typeof fetch = fetch) {
    const subscription = z.uuid().parse(config.subscriptionId);
    const group = z.string().min(1).max(90).regex(/^[a-zA-Z0-9_().-]+$/).parse(config.resourceGroupName);
    const account = z.string().regex(/^[a-z0-9]{3,24}$/).parse(config.storageAccount);
    const scope = `/subscriptions/${subscription}/resourceGroups/${group}`;
    this.costAnalysisUrl = `https://portal.azure.com/#view/Microsoft_Azure_CostManagement/CostAnalysis/scope/${encodeURIComponent(scope)}`;
    this.container = `https://management.azure.com/subscriptions/${subscription}/resourceGroups/${encodeURIComponent(group)}/providers/Microsoft.Storage/storageAccounts/${account}/blobServices/default/containers/audit`;
  }
  private async request(suffix: string, method = "GET", body?: unknown, etag?: string): Promise<Response> {
    const signal = AbortSignal.timeout(20000);
    const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: signal });
    if (!token) throw new AdministrationUnavailableError("Audit-WORM-Authentifizierung nicht verfuegbar.");
    const response = await this.send(`${this.container}${suffix}?api-version=2025-06-01`, {
      method, signal, redirect: "error", headers: { Authorization: `Bearer ${token.token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(etag ? { "If-Match": etag } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (response.status === 409 || response.status === 412) throw new AdminConflictError("Audit-WORM wurde inzwischen geaendert. Status neu laden.");
    if (!response.ok && !(method === "GET" && suffix === "/immutabilityPolicies/default" && response.status === 404)) {
      throw new AdministrationUnavailableError(`Audit-WORM-Anfrage fehlgeschlagen (HTTP ${response.status}). ARM-Berechtigungen pruefen und Status neu laden; kein bestaetigter Erfolg.`);
    }
    return response;
  }
  private async readDisabled(): Promise<AuditRetention> {
    const container = z.object({ properties: z.object({
      deleted: z.literal(false), hasImmutabilityPolicy: z.literal(false),
    }) }).safeParse(await (await this.request("")).json());
    if (!container.success) throw new AdministrationUnavailableError("Audit-WORM-Status widerspruechlich oder nicht bestaetigt. Status neu laden.");
    return auditRetentionSchema.parse({ state: "Disabled", days: null, etag: null });
  }
  async read(): Promise<AuditRetention> {
    const response = await this.request("/immutabilityPolicies/default");
    if (response.status === 404) return this.readDisabled();
    const data: unknown = await response.json();
    if (deletedPolicySchema.safeParse(data).success) return this.readDisabled();
    const policy = policySchema.parse(data);
    return auditRetentionSchema.parse({ state: policy.properties.state, days: policy.properties.immutabilityPeriodSinceCreationInDays, etag: policy.etag });
  }
  async activate(value: number, expectedETag: string | null): Promise<AuditRetention> {
    const days = retentionDaysSchema.parse(value);
    let current = await this.read();
    if (current.state === "Locked") {
      if (current.days !== days) throw new AdminConflictError("Audit-WORM ist bereits dauerhaft gesperrt. Keine Aenderung moeglich.");
      return current;
    }
    if (current.etag !== expectedETag || (current.state === "Unlocked" && current.days !== days)) {
      throw new AdminConflictError("Audit-WORM wurde inzwischen geaendert. Status neu laden.");
    }
    if (current.state === "Disabled") {
      await this.request("/immutabilityPolicies/default", "PUT", { properties: {
        immutabilityPeriodSinceCreationInDays: days, allowProtectedAppendWrites: false, allowProtectedAppendWritesAll: false,
      } });
      current = await this.read();
    }
    if (current.state !== "Unlocked" || current.days !== days) throw new AdminConflictError("Audit-WORM-Richtlinie nicht bestaetigt. Status neu laden.");
    await this.request("/immutabilityPolicies/default/lock", "POST", undefined, current.etag);
    const locked = await this.read();
    if (locked.state !== "Locked" || locked.days !== days) throw new AdministrationUnavailableError("Audit-WORM-Sperre nicht bestaetigt. Status neu laden, nicht blind wiederholen.");
    return locked;
  }
}
