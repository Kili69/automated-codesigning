import { z } from "zod";
import { defaultSiteTitle, siteTitleSchema } from "../layout.js";
import { foundrySettingsSchema } from "./foundry-client.js";

const configSchema = z.object({
  tenantId: z.uuid(),
  clientId: z.uuid(),
  siteTitle: siteTitleSchema.default(defaultSiteTitle),
  subscriptionId: z.uuid(),
  resourceGroupName: z.string().min(1).max(90).regex(/^[a-zA-Z0-9_().-]+$/).refine(value => !value.endsWith(".")),
  groups: z.object({
    requestor: z.union([z.uuid(), z.literal("")]).default("").transform(value => value.toLowerCase()),
    approver: z.union([z.uuid(), z.literal("")]).default("").transform(value => value.toLowerCase()),
    auditor: z.union([z.uuid(), z.literal("")]).default("").transform(value => value.toLowerCase()),
  }).refine(groups => {
    const ids = Object.values(groups).filter(Boolean);
    return new Set(ids).size === ids.length;
  }, "Konfigurierte Zugriffsgruppen muessen unterschiedlich sein."),
  storageAccount: z.string().regex(/^[a-z0-9]{3,24}$/),
  operationalWorkspaceId: z.uuid().optional(),
  administrationEnabled: z.boolean().default(false),
  accessPolicyEnabled: z.boolean().default(false),
  signingEnabled: z.boolean().default(false),
  signingAutoActivate: z.boolean().default(false),
  allowGlobalModels: z.boolean().default(false),
  keyVaultUri: z.string().regex(/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/$/).optional(),
  ...foundrySettingsSchema.shape,
}).refine(value => (!value.administrationEnabled && !value.signingEnabled && !value.signingAutoActivate) || Boolean(value.keyVaultUri), "Administration/Signing erfordert KEY_VAULT_URI.");

export type CloudConfig = z.infer<typeof configSchema>;

export function readCloudConfig(env: NodeJS.ProcessEnv): CloudConfig {
  if (env.LOCAL_UPLOAD_TEST === "true" || env.LOCAL_WORKFLOW_SIMULATION === "true") {
    throw new Error("Cloud-Pilot und lokale Simulation duerfen nicht gemeinsam laufen.");
  }
  return configSchema.parse({
    tenantId: env.ENTRA_TENANT_ID,
    clientId: env.ENTRA_CLIENT_ID,
    siteTitle: env.SITE_TITLE,
    subscriptionId: env.AZURE_SUBSCRIPTION_ID,
    resourceGroupName: env.AZURE_RESOURCE_GROUP,
    groups: {
      requestor: env.ENTRA_REQUESTOR_GROUP_ID,
      approver: env.ENTRA_APPROVER_GROUP_ID,
      auditor: env.ENTRA_AUDITOR_GROUP_ID,
    },
    storageAccount: env.AZURE_STORAGE_ACCOUNT,
    operationalWorkspaceId: env.AZURE_LOG_ANALYTICS_WORKSPACE_ID,
    administrationEnabled: z.enum(["true", "false"]).default("false").parse(env.ADMINISTRATION_ENABLED) === "true",
    accessPolicyEnabled: z.enum(["true", "false"]).default("false").parse(env.ACCESS_POLICY_ENABLED) === "true",
    signingEnabled: z.enum(["true", "false"]).default("false").parse(env.SIGNING_ENABLED) === "true",
    signingAutoActivate: z.enum(["true", "false"]).default("false").parse(env.SIGNING_AUTO_ACTIVATE) === "true",
    allowGlobalModels: z.enum(["true", "false"]).default("false").parse(env.ANALYSIS_MODEL_ALLOW_GLOBAL) === "true",
    keyVaultUri: env.KEY_VAULT_URI,
    foundryEndpoint: env.FOUNDRY_ENDPOINT,
    deployment: env.FOUNDRY_DEPLOYMENT,
    maxCodeCharacters: env.FOUNDRY_MAX_CODE_CHARACTERS ?? "24000",
  });
}
