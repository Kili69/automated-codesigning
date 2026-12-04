import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { operationalEventSchema, operationalQuerySchema, operationalViewSchema,
  type OperationalQuery, type OperationalView } from "../operational-models.js";
import { logOperational } from "../operations.js";
import type { CloudConfig } from "./config.js";
import { AdministrationUnavailableError } from "./admin-errors.js";

export interface OperationalLogsSource {
  read(input: OperationalQuery): Promise<OperationalView>;
}
const resultSchema = z.object({
  error: z.unknown().optional(),
  tables: z.array(z.object({
    name: z.string(), columns: z.array(z.object({ name: z.string(), type: z.string() })).max(10),
    rows: z.array(z.array(z.unknown()).max(10)).max(201),
  })).max(5),
});

export class AzureOperationalLogs implements OperationalLogsSource {
  constructor(private readonly config: Pick<CloudConfig, "operationalWorkspaceId" | "subscriptionId" | "resourceGroupName">,
    private readonly credential: TokenCredential, private readonly send: typeof fetch = fetch) {}

  async read(input: OperationalQuery): Promise<OperationalView> {
    const filter = operationalQuerySchema.parse(input);
    const checkedAt = new Date().toISOString();
    if (!this.config.operationalWorkspaceId) return { configured: false, checkedAt, entries: [], truncated: false };
    const scope = `/subscriptions/${this.config.subscriptionId}/resourceGroups/${this.config.resourceGroupName}/`;
    const query = `union isfuzzy=true
  (AppServiceConsoleLogs | where TimeGenerated > ago(${filter.hours}h) | where _ResourceId startswith ${JSON.stringify(scope)} | project TimeGenerated, Raw=ResultDescription),
  (ContainerAppConsoleLogs | where TimeGenerated > ago(${filter.hours}h) | where _ResourceId startswith ${JSON.stringify(scope)} | project TimeGenerated, Raw=Log)
| extend Entry=parse_json(Raw)
| where Entry.codesigningOperations == 1
${filter.component === "all" ? "" : `| where Entry.component == "${filter.component}"`}
${filter.severity === "all" ? "" : `| where Entry.severity == "${filter.severity}"`}
${filter.correlationId ? `| where Entry.correlationId == "${filter.correlationId}" or Entry.executionId == "${filter.correlationId}" or Entry.requestId == "${filter.correlationId}"` : ""}
| extend OccurredAt=todatetime(Entry.occurredAt)
| order by OccurredAt desc, TimeGenerated desc
| take 201
| project Entry=tostring(Entry)`;
    try {
      const signal = AbortSignal.timeout(25000);
      const token = await this.credential.getToken("https://api.loganalytics.io/.default", { abortSignal: signal });
      if (!token) throw new Error("Managed identity token unavailable.");
      const response = await this.send(`https://api.loganalytics.azure.com/v1/workspaces/${this.config.operationalWorkspaceId}/query`, {
        method: "POST", redirect: "error", signal,
        headers: { Authorization: `Bearer ${token.token}`, "Content-Type": "application/json", Prefer: "wait=20" },
        body: JSON.stringify({ query, timespan: `PT${filter.hours}H` }),
      });
      if (!response.ok) throw Object.assign(new Error("Operational query failed."), { statusCode: response.status });
      const result = resultSchema.parse(await response.json());
      const table = result.tables.find(table => table.name === "PrimaryResult");
      if (result.error || !table || table.columns.length !== 1 || table.columns[0]?.name !== "Entry") {
        throw new Error("Operational query incomplete.");
      }
      const entries = table.rows.map(row => {
        if (row.length !== 1 || typeof row[0] !== "string") throw new Error("Invalid operational row.");
        return operationalEventSchema.parse(JSON.parse(row[0]));
      });
      return operationalViewSchema.parse({ configured: true, checkedAt, entries: entries.slice(0, 200), truncated: entries.length > 200 });
    } catch (error) {
      logOperational("web.requestFailed", {}, error);
      throw new AdministrationUnavailableError("Betriebsprotokoll nicht verfügbar. Workspace, Leserechte und Log-Weiterleitung prüfen; neue Logs können einige Minuten benötigen.");
    }
  }
}
