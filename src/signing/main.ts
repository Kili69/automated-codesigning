import { ManagedIdentityCredential } from "@azure/identity";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { BlobObjectStore } from "../cloud/store.js";
import { CloudService } from "../cloud/service.js";
import { ReleaseService } from "../cloud/releases.js";
import { AuthenticodeSigner } from "./authenticode.js";
import { readSigningConfig } from "./config.js";
import { BlobAccessPolicy } from "../cloud/access-policy.js";
import { StoredSigningWorkflow } from "../cloud/signing-workflow.js";
import { GraphOutcomeMailer, OutcomeEmailWorker } from "../cloud/email-notifications.js";
import { KeyVaultSmtpPasswords } from "../cloud/email-settings.js";
import { ConfiguredOutcomeMailer } from "../cloud/smtp-mailer.js";
import { EmailTests } from "../cloud/email-tests.js";
import { runSigningCycle, processSigningEvent } from "./cycle.js";
import { logOperational, withOperationalExecution } from "../operations.js";
import { AzureAnalysisQueue } from "../analysis/queue.js";
import { BlobWorkerEvents, WorkerEvents, workerEventsEnabled } from "../workers/events.js";
import { runSigningQueue } from "../workers/signing-queue.js";

async function main() {
  const started = performance.now();
  const manual=z.enum(["true","false"]).default("false").parse(process.env.SIGNING_ENABLED)==="true";
  const automatic=z.enum(["true","false"]).default("false").parse(process.env.SIGNING_AUTO_ACTIVATE)==="true";
  if(!manual&&!automatic) {
    logOperational("signer.disabled");
    return;
  }
  const config=readSigningConfig(process.env);
  const credential=new ManagedIdentityCredential({ clientId: config.clientId });
  const store=new BlobObjectStore(config.storage,credential);
  const signingActive=manual||await new StoredSigningWorkflow(store).isEnabled();
  if(!signingActive) {
    logOperational("signer.waiting");
  }
  const cloud=new CloudService(store,{ async review() { throw new Error("Signaturdienst darf keine Analyse erzeugen."); } },"",24000);
  const policies=new BlobAccessPolicy(config.storage,credential,{ requestor: [],approver: [],auditor: [] });
  const releases=new ReleaseService(cloud,store,undefined,policies);
  const signer=new AuthenticodeSigner(config.vaultUri,credential);
  const worker={ tenantId: config.tenantId,objectId: config.principalId,roles: [] };
  const mailer=new ConfiguredOutcomeMailer(new GraphOutcomeMailer(credential),new KeyVaultSmtpPasswords(config.vaultUri,credential));
  const emails=new OutcomeEmailWorker(store,policies,releases,mailer,config.tenantId);
  const tests=new EmailTests(store);
  if(workerEventsEnabled(process.env)) {
    const queue=new AzureAnalysisQueue(config.storage,z.string().regex(/^[a-z0-9-]{3,63}$/).parse(process.env.SIGNING_QUEUE),credential);
    const repository=new BlobWorkerEvents(config.storage,credential);
    const events=new WorkerEvents(repository,{ async send() { throw new Error("Signer cannot publish analysis work."); } },queue,"signer");
    await runSigningQueue(queue,repository,event => processSigningEvent(event,{
      store,events,tenantId:config.tenantId,
      ...(signingActive?{ sign:(id:string)=>releases.process(id,worker,signer) }:{}),
      view:(id,actor)=>releases.getSubmission(id,actor),
      notify:(id,waiting)=>emails.process(id,waiting),test:id=>tests.process(id,config.tenantId,mailer),
    }));
    logOperational("signer.completed", { durationMs: Math.round(performance.now() - started) }); return;
  }
  const result=await runSigningCycle({
    store,...(signingActive? { sign: (id: string) => releases.process(id,worker,signer) }:{}),
    notify: id => emails.process(id),test: id => tests.process(id,config.tenantId,mailer),
  });
  if(result.signingFailed||result.mailFailed) { logOperational("signer.failed", { durationMs: Math.round(performance.now() - started) }); process.exitCode=1; }
  else logOperational("signer.completed", { durationMs: Math.round(performance.now() - started) });
}
await withOperationalExecution(randomUUID(), async () => {
  logOperational("signer.started");
  try { await main(); }
  catch (error) { logOperational("signer.failed", {}, error); process.exitCode = 1; }
});
