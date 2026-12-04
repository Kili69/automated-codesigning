import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { CertificateView } from "../admin-models.js";
import type { CertificateManager } from "./certificates.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { isMissingBlob, type AnalysisStore } from "./store.js";
import type { WorkerEventSink } from "../workers/events.js";

const activationSchema = z.object({
  id: z.uuid(), action: z.literal("signingWorkflow.activate"), occurredAt: z.iso.datetime(),
  source: z.enum(["certificate.import", "certificate.reconciliation"]),
  certificate: z.string().min(1), thumbprint: z.string().min(1),
}).strict();
const path = "signing-workflow.json";

export interface SigningWorkflowActivation {
  isEnabled(): Promise<boolean>;
  activate(certificate: CertificateView, source?: "certificate.import" | "certificate.reconciliation"): Promise<void>;
  reconcile(certificates: Pick<CertificateManager, "list">): Promise<void>;
}

/**
 * A durable activation marker is valid only with its byte-identical audit record.
 * Activation allows processing; each release must still validate its own certificate and evidence.
 */
export class StoredSigningWorkflow implements SigningWorkflowActivation {
  constructor(private readonly store: Pick<AnalysisStore, "get" | "putIfAbsent">, private readonly workerEvents?: WorkerEventSink) {}

  async isEnabled(): Promise<boolean> {
    let bytes: Buffer;
    try { bytes = await this.store.get("configuration", path); }
    catch (error) { if (isMissingBlob(error)) return false; throw error; }
    const activation = activationSchema.parse(JSON.parse(bytes.toString("utf8")));
    const audit = await this.store.get("audit", `administration/signing-workflow/${activation.id}.json`);
    if (!audit.equals(bytes)) throw new AdministrationUnavailableError("Signaturaktivierung stimmt nicht mit ihrem Audit ueberein.");
    return true;
  }

  async activate(certificate: CertificateView, source: "certificate.import" | "certificate.reconciliation" = "certificate.import"): Promise<void> {
    if (certificate.state !== "READY" || !certificate.protected || !certificate.expiresAt
      || Date.parse(certificate.expiresAt) <= Date.now() || !Number.isFinite(Date.parse(certificate.expiresAt))) {
      throw new AdministrationUnavailableError("Zertifikat ist nicht betriebsbereit; Signaturworkflow bleibt unveraendert.");
    }
    if (await this.isEnabled()) return;
    const activation = activationSchema.parse({ id: randomUUID(), action: "signingWorkflow.activate",
      occurredAt: new Date().toISOString(), source, certificate: certificate.name, thumbprint: certificate.thumbprint });
    const bytes = Buffer.from(JSON.stringify(activation));
    await this.store.putIfAbsent("audit", `administration/signing-workflow/${activation.id}.json`, bytes);
    const publish = await this.workerEvents?.prepare("signing-reconcile", activation.id);
    await this.store.putIfAbsent("configuration", path, bytes);
    if (!await this.isEnabled()) throw new AdministrationUnavailableError("Zertifikat importiert, Signaturaktivierung aber nicht bestaetigt. Status pruefen.");
    await publish?.();
  }

  async reconcile(certificates: Pick<CertificateManager, "list">): Promise<void> {
    if (await this.isEnabled()) return;
    const ready = (await certificates.list()).find(certificate => certificate.state === "READY" && certificate.protected
      && certificate.expiresAt && Date.parse(certificate.expiresAt) > Date.now());
    if (ready) await this.activate(ready, "certificate.reconciliation");
  }
}
