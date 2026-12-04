import { z } from "zod";

export function readSigningConfig(env: NodeJS.ProcessEnv) {
  return z.object({
    storage: z.string().regex(/^[a-z0-9]{3,24}$/), clientId: z.uuid(), principalId: z.uuid(), tenantId: z.uuid(),
    vaultUri: z.string().regex(/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/$/),
  }).parse({ storage: env.AZURE_STORAGE_ACCOUNT, clientId: env.AZURE_CLIENT_ID,
    principalId: env.WORKER_PRINCIPAL_ID, tenantId: env.ENTRA_TENANT_ID, vaultUri: env.KEY_VAULT_URI });
}
