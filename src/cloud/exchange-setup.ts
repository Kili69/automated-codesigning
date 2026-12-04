import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { mailboxSchema, type ExchangeSetupStatus } from "../email-models.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import type { CloudConfig } from "./config.js";

export interface ExchangeSetupSource {
  read(): Promise<ExchangeSetupStatus>;
}

const tagsSchema = z.record(z.string(), z.string());
const preparationSchema = z.object({
  CodeSigningEmailVersion: z.literal("1"),
  CodeSigningEmailSender: mailboxSchema,
  CodeSigningEmailClientId: z.uuid(),
  CodeSigningEmailPrincipalId: z.uuid(),
  CodeSigningEmailMailboxId: z.uuid(),
  CodeSigningEmailVerifiedAt: z.iso.datetime(),
});
const jobSchema = z.object({
  id: z.string(), tags: tagsSchema.nullable().optional(),
  identity: z.object({ userAssignedIdentities: z.record(z.string(), z.object({
    clientId: z.uuid().optional(), principalId: z.uuid().optional(),
  })).nullable().optional() }).optional(),
  properties: z.object({ template: z.object({ containers: z.array(z.object({
    env: z.array(z.object({ name: z.string(), value: z.string().optional() })).optional(),
  })) }) }),
});

export class AzureExchangeSetup implements ExchangeSetupSource {
  constructor(private readonly config: Pick<CloudConfig, "tenantId" | "subscriptionId" | "resourceGroupName">,
    private readonly credential: TokenCredential, private readonly transport: typeof fetch = fetch) {}

  private async get(path: string, version: string) {
    const token = await this.credential.getToken("https://management.azure.com/.default", { abortSignal: AbortSignal.timeout(10000) });
    if (!token) throw new AdministrationUnavailableError("Exchange-Setup-Status: Azure-Token fehlt.");
    const response = await this.transport(`https://management.azure.com${path}?api-version=${version}`, {
      headers: { Authorization: `Bearer ${token.token}` }, signal: AbortSignal.timeout(10000), redirect: "error",
    });
    if (response.status === 404) return undefined;
    if (!response.ok) throw new AdministrationUnavailableError(`Exchange-Setup-Status nicht verfuegbar (HTTP ${response.status}). Azure-Leserechte pruefen.`);
    return response.json() as Promise<unknown>;
  }

  async read(): Promise<ExchangeSetupStatus> {
    const groupId = `/subscriptions/${this.config.subscriptionId}/resourceGroups/${encodeURIComponent(this.config.resourceGroupName)}`;
    const group = z.object({ tags: tagsSchema.nullable().optional() }).optional().parse(await this.get(groupId, "2021-04-01"));
    const owner = group?.tags?.CodeSigningOwner;
    const suffix = owner?.match(/^codesigning-([a-f0-9]{12})$/)?.[1];
    const base = group?.tags?.CodeSigningBaseName ?? "";
    if (!suffix
      || (base !== "" && !/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(base)) || base.length > 30 || base.length === 1) {
      return { ready: false, reason: "installation-unconfirmed" };
    }
    const jobId = `${groupId}/providers/Microsoft.App/jobs/job-signing-${base ? `${base}-` : ""}${suffix}`;
    const job = jobSchema.optional().parse(await this.get(jobId, "2025-01-01"));
    if (!job || job.id.toLowerCase() !== decodeURIComponent(jobId).toLowerCase()
      || (job.tags?.CodeSigningOwner !== undefined && job.tags.CodeSigningOwner !== owner)
      || job.properties.template.containers.length !== 1) {
      return { ready: false, reason: "installation-unconfirmed" };
    }
    const preparation = preparationSchema.safeParse(job.tags);
    if (!preparation.success || Date.parse(preparation.data.CodeSigningEmailVerifiedAt) > Date.now() + 300000) {
      return { ready: false, reason: "not-prepared" };
    }
    const record = preparation.data;
    const env = job.properties.template.containers.flatMap(container => container.env ?? []);
    const matches = (name: string, value: string) => {
      const entries = env.filter(item => item.name === name);
      return entries.length === 1 && entries[0]!.value?.toLowerCase() === value.toLowerCase();
    };
    if (!matches("AZURE_CLIENT_ID", record.CodeSigningEmailClientId) || !matches("ENTRA_TENANT_ID", this.config.tenantId)
      || !Object.values(job.identity?.userAssignedIdentities ?? {}).some(identity =>
        identity.clientId?.toLowerCase() === record.CodeSigningEmailClientId.toLowerCase()
        && identity.principalId?.toLowerCase() === record.CodeSigningEmailPrincipalId.toLowerCase())) {
      return { ready: false, reason: "identity-changed" };
    }
    return { ready: true, sender: record.CodeSigningEmailSender, verifiedAt: record.CodeSigningEmailVerifiedAt };
  }
}
