import { z } from "zod";
import { automaticSigningModeSchema, type AutomaticSigningMode } from "./risk-levels.js";
import { emailSettingsSchema } from "./email-models.js";

export const certificateNameSchema = z.string().trim().min(1).max(64).regex(/^[^\p{Cc}\p{Cs}]+$/u);
export const vaultCertificateIdSchema = z.string().max(127).regex(/^cs-[a-z0-9][a-z0-9-]*$/);
export const certificateReferenceSchema = z.union([
  certificateNameSchema,
  vaultCertificateIdSchema,
]);
const groupIds = z.array(z.uuid().transform(id => id.toLowerCase())).max(10);
export const analysisDeploymentSchema = z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/);
export const analysisCatalogIdSchema = z.string().regex(/^catalog-[a-f0-9]{24}$/);
export const analysisModelSkuSchema = z.enum(["DataZoneStandard", "Standard", "GlobalStandard"]);
export const analysisModelProvisionSchema = z.object({
  model: analysisCatalogIdSchema, sku: analysisModelSkuSchema, capacity: z.number().int().positive(),
  revision: z.string().min(1).max(100), confirmed: z.literal(true),
}).strict();
export type AnalysisModelProvision = z.infer<typeof analysisModelProvisionSchema>;
export const modelCapacityOptionsSchema = z.object({
  minimum: z.number().int().positive(), maximum: z.number().int().positive(),
  step: z.number().int().positive().optional(), allowedValues: z.array(z.number().int().positive()).optional(),
}).strict();
export const analysisModelCapacitySchema = z.object({
  capacity: z.number().int().positive(), expectedCapacity: z.number().int().positive(),
  revision: z.string().min(1).max(100), confirmed: z.literal(true),
}).strict();
export const analysisCatalogModelSchema = z.object({
  id: analysisCatalogIdSchema, model: z.string().min(1).max(256), format: z.string().min(1).max(256),
  version: z.string().min(1).max(256), sku: analysisModelSkuSchema.nullable(),
  capacity: z.number().int().positive().nullable(), available: z.boolean(), reason: z.string().max(600).optional(),
  capacityOptions: modelCapacityOptionsSchema.optional(),
}).strict();
export const analysisModelsSchema = z.object({
  defaultDeployment: analysisDeploymentSchema,
  deployments: z.array(z.object({
    deployment: analysisDeploymentSchema, model: z.string().min(1).max(256),
    version: z.string().min(1).max(256), available: z.boolean(),
    sku: analysisModelSkuSchema.optional(), capacity: z.number().int().positive().optional(),
    capacityOptions: modelCapacityOptionsSchema.optional(),
  }).strict()).max(200),
  catalog: z.array(analysisCatalogModelSchema).max(1000).optional(),
}).strict();
export const analysisModelDeploymentResultSchema = z.object({ deployment: analysisDeploymentSchema }).strict();
export type AnalysisModels = z.infer<typeof analysisModelsSchema>;
/** RFC 3161 time-stamp authority URL as configured in the administration (http or https, no credentials). */
export const timestampUrlSchema = z.string().trim().min(1).max(2048).refine(value => {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password && !url.hash && url.hostname.length > 0;
  } catch { return false; }
}, "Gueltige http(s)-URL ohne Benutzername, Passwort oder Fragment erforderlich.");
/** Requestor group -> linked certificate name; groups without an entry use the certificate with the longest validity. */
const certificateLinks = z.record(z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/), certificateReferenceSchema).optional();
type GroupsShape = { requestor: string[]; approver?: string[] | undefined; auditor: string[]; certificates?: Record<string, string> | undefined };
const uniqueGroups = (value: GroupsShape) =>
  [value.requestor, value.approver, value.auditor].every(ids => !ids || new Set(ids).size === ids.length);
const linkedRequestors = (value: GroupsShape) => Object.keys(value.certificates ?? {}).every(id => value.requestor.includes(id));
const consistentSigningMode = (value: { automaticSigningMode?: AutomaticSigningMode | undefined; automaticSigningEnabled?: boolean | undefined }) =>
  value.automaticSigningMode === undefined || value.automaticSigningEnabled === undefined
  || value.automaticSigningEnabled === (value.automaticSigningMode !== "manual");
export const accessGroupsSchema = z.object({ requestor: groupIds, approver: groupIds, auditor: groupIds, certificates: certificateLinks,
  emailNotifications: emailSettingsSchema.optional(),
  timestampUrl: timestampUrlSchema.optional(), analysisDeployment: analysisDeploymentSchema.optional(),
  automaticSigningEnabled: z.boolean().optional(), automaticSigningMode: automaticSigningModeSchema.optional() }).strict()
  .refine(consistentSigningMode, "Freigaberegel und bisherige Automatikeinstellung widersprechen sich.")
  .refine(uniqueGroups, "Gruppen duerfen je Rolle nur einmal vorkommen.")
  .refine(linkedRequestors, "Zertifikate koennen nur gespeicherten Code-Signing-Requestor-Gruppen zugeordnet werden.");
/** Stored revisions before approver management lack `approver`; readers fall back to the installer approver group. */
export const storedAccessGroupsSchema = z.object({ requestor: groupIds, approver: groupIds.optional(), auditor: groupIds, certificates: certificateLinks,
  emailNotifications: emailSettingsSchema.optional(),
  timestampUrl: timestampUrlSchema.optional(), analysisDeployment: analysisDeploymentSchema.optional(),
  automaticSigningEnabled: z.boolean().optional(), automaticSigningMode: automaticSigningModeSchema.optional() }).strict()
  .refine(consistentSigningMode, "Freigaberegel und bisherige Automatikeinstellung widersprechen sich.")
  .refine(uniqueGroups, "Gruppen duerfen je Rolle nur einmal vorkommen.")
  .refine(linkedRequestors, "Zertifikate koennen nur gespeicherten Code-Signing-Requestor-Gruppen zugeordnet werden.");
/** Certificate fixed at check-in for the requestor's linked group; absent means "longest validity". */
export const certificateBindingSchema = z.object({
  groupId: z.uuid(), certificateName: certificateReferenceSchema, certificateId: vaultCertificateIdSchema,
  expiresAt: z.iso.datetime().optional(),
}).strict();
export type CertificateBinding = z.infer<typeof certificateBindingSchema>;
export const groupSchema = z.object({ id: z.uuid(), displayName: z.string().min(1).max(256), available: z.boolean() });
export const groupSearchSchema = z.object({ groups: z.array(groupSchema).max(20), more: z.boolean() }).strict();
export const retentionDaysSchema = z.number().int().min(1).max(146000);
export const auditRetentionSchema = z.discriminatedUnion("state", [
  z.object({ state: z.literal("Disabled"), days: z.null(), etag: z.null() }).strict(),
  z.object({ state: z.enum(["Unlocked", "Locked"]), days: retentionDaysSchema, etag: z.string().min(1).max(256) }).strict(),
]);
export const auditRetentionActivationSchema = z.object({
  days: retentionDaysSchema, etag: z.string().min(1).max(256).nullable(),
  confirmed: z.literal(true), confirmation: z.literal("WORM"),
}).strict();
export type AuditRetention = z.infer<typeof auditRetentionSchema>;
export const accessViewSchema = z.object({
  revision: z.string().min(1), groups: accessGroupsSchema,
  directory: z.array(groupSchema), updatedAt: z.string().nullable(),
  warning: z.string().nullable().default(null),
});
const subjectPart = z.string().trim().min(1).max(100).regex(/^[^"\\\x00-\x1f\x7f]+$/);
export const certificateRequestSchema = z.object({
  name: certificateNameSchema, commonName: subjectPart, organization: subjectPart,
  organizationalUnit: subjectPart.optional(), locality: subjectPart.optional(), state: subjectPart.optional(),
  country: z.string().regex(/^[A-Z]{2}$/), keySize: z.union([z.literal(2048), z.literal(3072), z.literal(4096)]),
  validityMonths: z.number().int().min(1).max(36),
}).strict();
export const certificateViewSchema = z.object({
  name: certificateReferenceSchema, state: z.enum(["PENDING", "READY", "DISABLED", "UNSAFE", "FAILED"]),
  subject: z.string(), expiresAt: z.string().nullable(), thumbprint: z.string(),
  protected: z.boolean(),
});
export const certificateListSchema = z.object({ certificates: z.array(certificateViewSchema).max(1000) });
export const csrViewSchema = z.object({ name: certificateReferenceSchema, csrPem: z.string().min(1) });
export const certificateRequestAcceptedSchema = z.object({ name: certificateNameSchema, status: z.literal("PENDING") });
export const certificateDeletedSchema = z.object({ name: certificateReferenceSchema, status: z.literal("SOFT_DELETED"), retentionDays: z.literal(90) });
export type AccessGroups = z.infer<typeof accessGroupsSchema>;
export type AccessView = z.infer<typeof accessViewSchema>;
export type CertificateRequest = z.infer<typeof certificateRequestSchema>;
export type CertificateView = z.infer<typeof certificateViewSchema>;
