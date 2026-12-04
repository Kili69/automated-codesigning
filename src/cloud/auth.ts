import { createRemoteJWKSet, jwtVerify, errors, type JWTVerifyGetKey } from "jose";
import { z } from "zod";
import type { CloudConfig } from "./config.js";
import type { GroupAuthorizer } from "./membership.js";
import { rolePages, type CloudPage } from "../navigation.js";
export type { CloudPage } from "../navigation.js";

export const actorSchema = z.object({
  tenantId: z.uuid(),
  objectId: z.uuid(),
  displayName: z.string().trim().min(1).max(256).refine(value => !/[\u0000-\u001f\u007f]/.test(value)).optional(),
  roles: z.array(z.enum(["Submitter", "Approver", "Audit.Reader", "Administrator"])),
}).strict();
export type CloudActor = z.infer<typeof actorSchema>;

export class AuthenticationError extends Error {}
export class AuthenticationUnavailableError extends Error {}
export class AuthorizationError extends Error {}

export function pagesForRoles(roles: CloudActor["roles"]): CloudPage[] {
  const pages = rolePages.filter(page => roles.includes(page.role)).map(page => page.path);
  if (!pages.length) throw new AuthorizationError("Keine Zugriffsgruppe oder aktive RG-Administrationsrolle vorhanden.");
  return pages;
}

export function pageForRoles(roles: CloudActor["roles"]): CloudPage {
  return pagesForRoles(roles)[0]!;
}

export interface Authenticator {
  authenticate(header: string | undefined): Promise<CloudActor>;
}

export class EntraAuthenticator implements Authenticator {
  private readonly key: JWTVerifyGetKey;

  constructor(
    private readonly config: Pick<CloudConfig, "tenantId" | "clientId">,
    private readonly groups: GroupAuthorizer,
    key?: JWTVerifyGetKey,
  ) {
    this.key = key ?? createRemoteJWKSet(
      new URL(`https://login.microsoftonline.com/${config.tenantId}/discovery/v2.0/keys`),
      { timeoutDuration: 5000, cooldownDuration: 30000 },
    );
  }

  async authenticate(header: string | undefined): Promise<CloudActor> {
    if (!header || !/^Bearer [A-Za-z0-9._-]+$/.test(header)) {
      throw new AuthenticationError("Ein Entra-Access-Token ist erforderlich.");
    }
    let payload;
    try {
      ({ payload } = await jwtVerify(header.slice(7), this.key, {
        issuer: `https://login.microsoftonline.com/${this.config.tenantId}/v2.0`,
        audience: this.config.clientId,
        algorithms: ["RS256"],
        requiredClaims: ["exp", "iat", "nbf", "oid", "tid", "azp", "scp", "ver"],
        clockTolerance: 5,
      }));
    } catch (error) {
      if (error instanceof errors.JOSEError && error.code !== "ERR_JWKS_TIMEOUT") {
        throw new AuthenticationError("Ungueltiges oder abgelaufenes Access-Token.");
      }
      throw new AuthenticationUnavailableError("Entra-Signaturschluessel nicht verfuegbar.", { cause: error });
    }
    if (payload.tid !== this.config.tenantId || payload.ver !== "2.0"
      || payload.azp !== this.config.clientId || typeof payload.scp !== "string"
      || !payload.scp.split(" ").includes("access_as_user")) {
      throw new AuthenticationError("Token ist nicht fuer diese Anwendung bestimmt.");
    }
    const roles = z.array(z.string()).safeParse(payload.roles ?? []);
    if (!roles.success) throw new AuthenticationError("Ungueltige Rollenclaims.");
    const actor = actorSchema.safeParse({
      tenantId: payload.tid, objectId: payload.oid,
      ...(payload.name !== undefined ? { displayName: payload.name } : {}),
      roles: [],
    });
    if (!actor.success) throw new AuthenticationError("Ungueltige Benutzeridentitaet.");
    const membershipRoles = await this.groups.getRoles(actor.data.objectId);
    if (!membershipRoles.length) throw new AuthorizationError("Mitgliedschaft in einer konfigurierten CodeSigning-Gruppe erforderlich.");
    return { ...actor.data, roles: membershipRoles };
  }
}

export function readAppServiceIdentity(header: string | undefined, tenantId: string): string {
  return readAppServiceProfile(header, tenantId).objectId;
}

/**
 * Parse claims already authenticated by Easy Auth, not an arbitrary caller header.
 * The caller must enforce the platform trust boundary; Base64/schema checks are not authentication.
 */
export function readAppServiceProfile(header: string | undefined, tenantId: string): Pick<CloudActor, "tenantId" | "objectId" | "displayName"> {
  if (!header || header.length > 16384 || !/^[A-Za-z0-9+/]+={0,2}$/.test(header)) {
    throw new AuthenticationError("Verifizierte App-Service-Anmeldung erforderlich.");
  }
  const bytes = Buffer.from(header, "base64");
  if (bytes.toString("base64") !== header) throw new AuthenticationError("Ungueltige Plattformidentitaet.");
  let value: unknown;
  try { value = JSON.parse(bytes.toString("utf8")); }
  catch { throw new AuthenticationError("Ungueltige Plattformidentitaet."); }
  const principal = z.object({
    auth_typ: z.literal("aad"),
    claims: z.array(z.object({ typ: z.string(), val: z.string() })).max(200),
  }).safeParse(value);
  if (!principal.success) throw new AuthenticationError("Ungueltige Plattformidentitaet.");
  const tenants = principal.data.claims.filter(claim => ["tid", "http://schemas.microsoft.com/identity/claims/tenantid"].includes(claim.typ));
  const objects = principal.data.claims.filter(claim => ["oid", "http://schemas.microsoft.com/identity/claims/objectidentifier"].includes(claim.typ));
  const object = z.uuid().safeParse(objects[0]?.val);
  if (tenants.length !== 1 || tenants[0]?.val !== tenantId || objects.length !== 1 || !object.success) {
    throw new AuthenticationError("Plattformidentitaet gehoert nicht zum konfigurierten Tenant.");
  }
  const names = principal.data.claims.filter(claim => claim.typ === "name");
  if (names.length > 1) throw new AuthenticationError("Mehrdeutiger Entra-Anzeigename.");
  const profile = actorSchema.omit({ roles: true }).safeParse({
    tenantId, objectId: object.data.toLowerCase(),
    ...(names[0] ? { displayName: names[0].val } : {}),
  });
  if (!profile.success) throw new AuthenticationError("Ungueltiger Entra-Anzeigename.");
  return profile.data;
}
