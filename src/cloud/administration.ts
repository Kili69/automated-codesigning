import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { logOperational } from "../operations.js";
import { AuthenticationUnavailableError, AuthorizationError, type CloudActor } from "./auth.js";
import type { GroupAuthorizer } from "./membership.js";
import type { CloudConfig } from "./config.js";
import { RoleCache } from "./role-cache.js";
import { PolicyUnavailableError } from "./access-policy.js";

const adminRoles = new Set([
  "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", // Owner
  "b24988ac-6180-42a0-ab88-20f7382dd24c", // Contributor
]);
const assignmentsSchema = z.object({
  value: z.array(z.object({
    properties: z.object({
      roleDefinitionId: z.string().regex(/^\/(?:subscriptions\/[a-f0-9-]+\/)?providers\/Microsoft\.Authorization\/roleDefinitions\/[a-f0-9-]+$/i),
      scope: z.string().min(1),
      condition: z.string().nullable().optional(),
    }),
  })).max(10000),
  nextLink: z.url().nullable().optional(),
});

export class AzureRbacAuthorizer implements GroupAuthorizer {
  private readonly scope: string;
  private readonly cache: RoleCache;
  private readyProbe: Promise<boolean> | undefined;
  private probeAt = 0;

  constructor(
    config: Pick<CloudConfig, "subscriptionId" | "resourceGroupName">,
    private readonly credential: TokenCredential,
    private readonly send: typeof fetch = fetch,
    private readonly now: () => number = Date.now,
  ) {
    this.scope = `/subscriptions/${config.subscriptionId}/resourceGroups/${config.resourceGroupName}`;
    this.cache = new RoleCache(now);
  }

  private async assignments(objectId?: string): Promise<boolean> {
    const signal = AbortSignal.timeout(10000);
    const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: signal });
    if (!token) throw new Error("Kein Managed-Identity-Token fuer Azure-Rollenpruefung.");
    const url = new URL(`https://management.azure.com${this.scope}/providers/Microsoft.Authorization/roleAssignments`);
    url.searchParams.set("api-version", "2022-04-01");
    url.searchParams.set("$filter", objectId ? `atScope() and assignedTo('${objectId}')` : "atScope()");
    const seen = new Set<string>();
    let next: URL | undefined = url;
    let administrator = false;
    while (next) {
      if (seen.has(next.href) || seen.size >= 100) throw new Error("Azure-Rollenliste ist zyklisch oder zu gross.");
      seen.add(next.href);
      const response = await this.send(next, {
        signal, redirect: "error", headers: { Authorization: `Bearer ${token.token}` },
      });
      if (!response.ok) throw new Error(`Azure-Rollenpruefung fehlgeschlagen (HTTP ${response.status}).`);
      const result = assignmentsSchema.parse(await response.json());
      for (const assignment of result.value) {
        const { scope, roleDefinitionId, condition } = assignment.properties;
        const normalized = scope.toLowerCase();
        const subscription = this.scope.toLowerCase().split("/resourcegroups/")[0]!;
        const inherited = normalized === this.scope.toLowerCase() || normalized === subscription || normalized === "/"
          || /^\/providers\/microsoft\.management\/managementgroups\/[^/]+$/.test(normalized);
        if (!inherited) throw new Error("Azure lieferte eine Rollenzuweisung ausserhalb des angefragten RG-Bereichs.");
        if (adminRoles.has(roleDefinitionId.split("/").at(-1)!.toLowerCase())) {
          if (condition) {
            console.warn("Bedingte Azure-Administrationsrolle wird nicht fuer die Website verwendet.");
          } else {
            administrator = true;
          }
        }
      }
      next = result.nextLink ? new URL(result.nextLink) : undefined;
      if (next && (next.origin !== url.origin || next.pathname.toLowerCase() !== url.pathname.toLowerCase()
        || next.username || next.password || next.hash
        || next.searchParams.get("api-version") !== url.searchParams.get("api-version")
        || next.searchParams.get("$filter") !== url.searchParams.get("$filter"))) {
        throw new Error("Ungueltiger Azure-Paginierungslink.");
      }
    }
    return administrator;
  }

  async getRoles(value: string): Promise<CloudActor["roles"]> {
    const objectId = z.uuid().parse(value).toLowerCase();
    return this.cache.get(objectId, async () => {
      try { return await this.assignments(objectId) ? ["Administrator"] : []; }
      catch (cause) {
        logOperational("web.authorizationFailed", {}, cause);
        throw new AuthenticationUnavailableError("Administrationsrechte koennen nicht verifiziert werden.", { cause });
      }
    });
  }

  async isReady(): Promise<boolean> {
    if (!this.readyProbe || this.now() - this.probeAt >= 60000) {
      this.probeAt = this.now();
      this.readyProbe = (async () => {
        try { await this.assignments(); return true; }
        catch (error) {
          logOperational("web.authorizationFailed", {}, error);
          return false;
        }
      })();
    }
    return this.readyProbe;
  }
}

export class ApplicationAuthorizer implements GroupAuthorizer {
  constructor(private readonly groups: GroupAuthorizer, private readonly administrators: GroupAuthorizer) {}

  // A separately verified RG administrator can repair a broken workflow policy.
  // This exception must not turn unrelated Graph/ARM failures into granted access.
  async getRoles(objectId: string): Promise<CloudActor["roles"]> {
    let policyFailure: PolicyUnavailableError | undefined;
    const [groups, administrators] = await Promise.all([
      this.groups.getRoles(objectId).catch(error => {
        if (error instanceof AuthorizationError) return [];
        if (error instanceof PolicyUnavailableError) { policyFailure = error; return []; }
        throw error;
      }),
      this.administrators.getRoles(objectId),
    ]);
    const roles = [...groups, ...administrators];
    if (policyFailure && !administrators.includes("Administrator")) throw policyFailure;
    if (!roles.length) throw new AuthorizationError("Keine CodeSigning-Gruppe oder aktive Owner-/Contributor-Rolle auf der Loesungs-RG.");
    return roles;
  }

  async isReady(): Promise<boolean> {
    const checks = await Promise.all([this.groups.isReady(), this.administrators.isReady()]);
    return checks.every(Boolean);
  }
}
