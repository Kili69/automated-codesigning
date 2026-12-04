import type { AnalysisQueue } from "../analysis/queue.js";
import { logOperational } from "../operations.js";
import { workerEventSchema, type WorkerEvent, type WorkerEventRepository } from "./events.js";
import { z } from "zod";

export type SigningWorkResult = boolean | { retryAfterSeconds: number };

/**
 * Serialize work by its durable outbox lease, not by queue delivery alone.
 * Remove confirmed work before acknowledging the message; persist a retry delay
 * in the outbox as well as queue visibility so recovery respects intentional deferral.
 */
export async function runSigningQueue(queue: AnalysisQueue, repository: WorkerEventRepository,
  process: (event: WorkerEvent) => Promise<SigningWorkResult>, now = Date.now): Promise<void> {
  const deadline = now() + 240000;
  for (let count = 0; count < 10 && now() < deadline; count++) {
    const message = await queue.receive();
    if (!message) return;
    let event: WorkerEvent | undefined;
    let removed = false;
    let renewal: Promise<void> = Promise.resolve();
    let leaseLost = false;
    let claim: Awaited<ReturnType<WorkerEventRepository["claim"]>> | undefined;
    let timer: ReturnType<typeof setInterval> | undefined;
    try {
      event = workerEventSchema.parse(JSON.parse(message.text));
      if (event.kind === "analysis") throw new Error("Analysis event in signing queue.");
      claim = await repository.claim(event);
      if (claim.state === "missing") { await queue.complete(message); continue; }
      if (claim.state === "busy") { await queue.defer(message, 60); continue; }
      const { lease } = claim;
      timer = setInterval(() => {
        renewal = renewal.then(() => lease.renew()).catch(() => { leaseLost = true; });
      }, 15000);
      timer.unref();
      const complete = await process(event);
      await renewal;
      if (leaseLost) throw new Error("Worker event lease lost.");
      await lease.renew();
      if (complete !== true) {
        const delay = typeof complete === "object" ? z.number().int().min(1).max(604800).parse(complete.retryAfterSeconds) : 60;
        await lease.postpone(delay);
        await queue.defer(message, delay);
        continue;
      }
      await lease.remove(); removed = true;
      await queue.complete(message);
    } catch (error) {
      const context = { ...(event ? { correlationId: event.id } : {}), attempt: message.attempts };
      logOperational("signer.failed", context, error);
      if (removed) throw error;
      if (message.attempts >= 5) {
        if (event && claim?.state === "claimed") {
          await repository.quarantine(event);
          await renewal;
          if (leaseLost) throw new Error("Cannot quarantine after event lease loss.");
          await claim.lease.remove(); removed = true;
        }
        await queue.quarantine(message, "Signing event failed; inspect operational logs and durable receipts.");
        logOperational("signer.quarantined", context, error);
      } else {
        await queue.defer(message, 60);
        logOperational("signer.retry", { ...context, retryAfterSeconds: 60 }, error);
      }
    } finally {
      if (timer) clearInterval(timer);
      await renewal;
      if (claim?.state === "claimed" && !removed) await claim.lease.release();
    }
  }
}
