import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { logOperational } from "../operations.js";
import type { CloudConfig } from "./config.js";
import { AuthenticationUnavailableError, AuthorizationError, type CloudActor } from "./auth.js";
import { RoleCache } from "./role-cache.js";
import { PolicyUnavailableError, type AccessPolicyReader } from "./access-policy.js";

export interface GroupAuthorizer {
  getRoles(objectId: string): Promise<CloudActor["roles"]>;
  isReady(): Promise<boolean>;
}

const resultSchema = z.object({
  value: z.array(z.object({ id: z.uuid() })).max(1),
  "@odata.count": z.number().int().min(0).max(1).optional(),
  "@odata.nextLink": z.never().optional(),
});

export class GraphGroupAuthorizer implements GroupAuthorizer {
  private readonly cache: RoleCache;
  private readyProbe: Promise<boolean> | undefined;
  private probeAt = 0;
  private probeRevision = "";

  constructor(
    private readonly groups: CloudConfig["groups"],
    private readonly credential: TokenCredential,
    private readonly send: typeof fetch = fetch,
    private readonly now: () => number = Date.now,
    private readonly policies?: AccessPolicyReader,
  ) { this.cache = new RoleCache(now); }

  private async members(groupId: string, objectId?: string): Promise<boolean> {
    const signal = AbortSignal.timeout(10000);
    const token = await this.credential.getToken("https://graph.microsoft.com/.default", { abortSignal: signal });
    if (!token) throw new Error("Kein Managed-Identity-Token fuer Gruppenpruefung.");
    const path = objectId ? "transitiveMembers/microsoft.graph.user" : "transitiveMembers";
    const url = new URL(`https://graph.microsoft.com/v1.0/groups/${groupId}/${path}`);
    url.searchParams.set("$select", "id");
    url.searchParams.set("$top", "1");
    url.searchParams.set("$count", "true");
    if (objectId) {
      url.searchParams.set("$filter", `id eq '${objectId}'`);
    }
    const response = await this.send(url, {
      signal, redirect: "error",
      headers: { Authorization: `Bearer ${token.token}`, ConsistencyLevel: "eventual" },
    });
    if (response.status === 404 && this.policies) throw new PolicyUnavailableError("Eine konfigurierte Entra-Gruppe ist nicht mehr auffindbar.");
    if (!response.ok) throw new Error(`Gruppenpruefung fehlgeschlagen (HTTP ${response.status}).`);
    if (!objectId) {
      z.object({ value: z.array(z.object({ id: z.uuid() })).max(1) }).parse(await response.json());
      return true;
    }
    const result = resultSchema.parse(await response.json());
    if (result.value.some(member => member.id.toLowerCase() !== objectId)
      || (result["@odata.count"] !== undefined && result["@odata.count"] !== result.value.length)) {
      throw new Error("Microsoft Graph lieferte eine unerwartete Mitgliedschaft.");
    }
    return result.value.length === 1;
  }

  async isMember(groupId: string, objectId: string): Promise<boolean> {
    return this.members(z.uuid().parse(groupId).toLowerCase(), z.uuid().parse(objectId).toLowerCase());
  }

  async getRoles(value: string): Promise<CloudActor["roles"]> {
    const objectId = z.uuid().parse(value).toLowerCase();
    const policy = await this.snapshot();
    const result = await this.cache.get(`${objectId}:${policy.revision}`, async (): Promise<CloudActor["roles"]> => {
      try {
        const ids = [...new Set([...policy.groups.requestor, ...policy.groups.approver, ...policy.groups.auditor])];
        const membership = new Map(await Promise.all(ids.map(async id => [id, await this.members(id, objectId)] as const)));
        const result: CloudActor["roles"] = [];
        if (policy.groups.requestor.some(id => membership.get(id))) result.push("Submitter");
        if (policy.groups.approver.some(id => membership.get(id))) result.push("Approver");
        if (policy.groups.auditor.some(id => membership.get(id))) result.push("Audit.Reader");
        return result;
      } catch (cause) {
        if (cause instanceof PolicyUnavailableError) throw cause;
        logOperational("web.authorizationFailed", {}, cause);
        throw new AuthenticationUnavailableError("Gruppenmitgliedschaft kann nicht verifiziert werden.", { cause });
      }
    });
    if (!result.length) throw new AuthorizationError("Mitgliedschaft in einer konfigurierten CodeSigning-Gruppe erforderlich.");
    return [...result];
  }

  async isReady(): Promise<boolean> {
    let policy;
    try { policy = await this.snapshot(); }
    catch (error) { logOperational("web.authorizationFailed", {}, error); return false; }
    if ("warning" in policy && policy.warning) { console.error(policy.warning); return false; }
    if (!this.readyProbe || this.now() - this.probeAt >= 60000 || this.probeRevision !== policy.revision) {
      this.probeRevision = policy.revision;
      this.probeAt = this.now();
      this.readyProbe = (async () => {
        try {
          await Promise.all([...new Set([...policy.groups.requestor, ...policy.groups.approver, ...policy.groups.auditor])].map(group => this.members(group)));
          return true;
        } catch (error) {
          logOperational("web.authorizationFailed", {}, error);
          return false;
        }
      })();
    }
    return this.readyProbe;
  }

  private async snapshot() {
    if (!this.policies) return { revision: "environment", groups: {
      requestor: [this.groups.requestor].filter(Boolean), approver: [this.groups.approver].filter(Boolean), auditor: [this.groups.auditor].filter(Boolean),
    } };
    try { return await this.policies.read(); }
    catch (cause) {
      if (cause instanceof PolicyUnavailableError) throw cause;
      throw new PolicyUnavailableError("Berechtigungskonfiguration nicht verfuegbar.", { cause });
    }
  }
}
