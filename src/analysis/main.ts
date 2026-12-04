import { ManagedIdentityCredential } from "@azure/identity";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { BlobObjectStore } from "../cloud/store.js";
import { AzureAnalysisQueue } from "./queue.js";
import { PowerShellAnalyzer } from "./powershell.js";
import { SemgrepAnalyzer } from "./semgrep.js";
import { AnalysisWorker } from "./worker.js";
import { GitleaksScanner } from "./gitleaks.js";
import { FoundrySecurityAssessor } from "./assessment.js";
import { foundrySettingsSchema } from "../cloud/foundry-client.js";
import { installedScannerVersions, verifyScannerVersions } from "./scanner-health.js";
import { logOperational, withOperationalExecution } from "../operations.js";
import { BlobWorkerEvents, WorkerEvents, workerEventsEnabled } from "../workers/events.js";

async function main() {
  const config = z.object({
    account: z.string().regex(/^[a-z0-9]{3,24}$/),
    queue: z.string().regex(/^[a-z0-9-]{3,63}$/),
    clientId: z.uuid(), principalId: z.uuid(),
    foundry: foundrySettingsSchema,
  }).parse({
    account: process.env.AZURE_STORAGE_ACCOUNT, queue: process.env.ANALYSIS_QUEUE,
    clientId: process.env.AZURE_CLIENT_ID, principalId: process.env.WORKER_PRINCIPAL_ID,
    foundry: { foundryEndpoint: process.env.FOUNDRY_ENDPOINT, deployment: process.env.FOUNDRY_DEPLOYMENT,
      maxCodeCharacters: process.env.FOUNDRY_MAX_CODE_CHARACTERS ?? "24000" },
  });
  const credential = new ManagedIdentityCredential({ clientId: config.clientId });
  await verifyScannerVersions(await installedScannerVersions());
  const analyzer = new PowerShellAnalyzer();
  const secretScanner = new GitleaksScanner();
  const assessor = new FoundrySecurityAssessor(config.foundry, credential);
  const sourceAnalyzer = new SemgrepAnalyzer();
  const queue = new AzureAnalysisQueue(config.account, config.queue, credential);
  const events = workerEventsEnabled(process.env) ? new WorkerEvents(new BlobWorkerEvents(config.account, credential),
    queue, new AzureAnalysisQueue(config.account, z.string().regex(/^[a-z0-9-]{3,63}$/).parse(process.env.SIGNING_QUEUE), credential), "analysis") : undefined;
  const worker = new AnalysisWorker(
    new BlobObjectStore(config.account, credential),
    queue,
    analyzer, config.principalId, undefined, secretScanner, assessor, sourceAnalyzer, events,
  );
  await worker.run();
}
await withOperationalExecution(randomUUID(), async () => {
  const started = performance.now();
  logOperational("analysis.started");
  try {
    await main();
    logOperational("analysis.completed", { durationMs: Math.round(performance.now() - started) });
  } catch (error) {
    logOperational("analysis.failed", { durationMs: Math.round(performance.now() - started) }, error);
    process.exitCode = 1;
  }
});
