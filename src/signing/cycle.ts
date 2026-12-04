import { z } from "zod";
import type { ObjectStore } from "../cloud/store.js";
import { logOperational } from "../operations.js";
import { manifestSchema } from "../cloud/service.js";
import type { CloudActor } from "../cloud/auth.js";
import type { ReleaseView } from "../release-models.js";
import type { EmailTestStatus } from "../email-models.js";
import type { WorkerEvent, WorkerEvents } from "../workers/events.js";
import { reconcileSigningPage } from "../workers/reconcile.js";
import { EmailRejectedError } from "../cloud/email-notifications.js";
import type { SigningWorkResult } from "../workers/signing-queue.js";

/** Dispatch wake-up signals only after rereading the manifest and authoritative release view. */
export async function processSigningEvent(event: WorkerEvent, options: {
  store: Pick<ObjectStore, "get" | "listPage">;
  events: WorkerEvents;
  tenantId: string;
  sign?: (id: string) => Promise<unknown>;
  view(id: string, actor: CloudActor): Promise<{ release: ReleaseView }>;
  notify(id: string, waiting?: (seconds: number) => void): Promise<"accepted" | "waiting" | undefined>;
  test(id: string): Promise<EmailTestStatus>;
}): Promise<SigningWorkResult> {
  if (event.kind === "analysis") throw new Error("Analysis event cannot authorize signing.");
  if (event.kind === "signing-reconcile") {
    await reconcileSigningPage(event, options.store, options.events); return true;
  }
  if (event.kind === "email-test") {
    const result = await options.test(event.id);
    return result.state !== "QUEUED" && result.state !== "SENDING";
  }
  const manifest = manifestSchema.parse(JSON.parse((await options.store.get("manifests", `${event.id}.json`)).toString("utf8")));
  if (manifest.id !== event.id || manifest.submitter.tenantId !== options.tenantId) throw new Error("Signing event tenant or identity mismatch.");
  const before = await options.view(event.id, manifest.submitter);
  if (before.release.state === "AWAITING_ANALYSIS" && event.kind === "signing-analysis") return true;
  if (event.kind === "signing-decision" && ["AWAITING_ANALYSIS", "AWAITING_APPROVAL"].includes(before.release.state)) {
    throw new Error("Signing decision is not durably confirmed.");
  }
  await options.sign?.(event.id);
  const current = await options.view(event.id, manifest.submitter);
  if (current.release.state === "UNCERTAIN") throw new Error("Signing evidence is unconfirmed.");
  let retryAfterSeconds = 60;
  try {
    if (await options.notify(event.id, seconds => { retryAfterSeconds = seconds; }) === "waiting") return { retryAfterSeconds };
  } catch (error) {
    if (!(error instanceof EmailRejectedError)) throw error;
    return { retryAfterSeconds: z.number().int().min(1).max(604800).parse(error.retryAfterSeconds) };
  }
  return !options.sign || !["AWAITING_ANALYSIS", "QUEUED", "SIGNING"].includes(current.release.state);
}

export async function runSigningCycle(options: {
  store: Pick<ObjectStore, "listPage">;
  sign?: (id: string) => Promise<unknown>;
  notify: (id: string) => Promise<unknown>;
  test: (id: string) => Promise<unknown>;
  now?: () => number;
}) {
  const now = options.now ?? Date.now;
  const started = now();
  async function phase(stage: "signing" | "email" | "email-test", container: "manifests" | "decisions", prefix: string, action: (path: string) => Promise<unknown>, deadline: number) {
    let failed = false;
    let itemCount = 0, failureCount = 0;
    const phaseStarted = now();
    let continuation: string | undefined;
    logOperational("signer.phaseStarted", { stage });
    try {
      do {
        const page = await options.store.listPage(container, prefix, 25, continuation);
        for (const path of page.paths) {
          if (now() >= deadline) {
            logOperational("signer.timeBudget", { stage, itemCount, durationMs: Math.max(0, now() - phaseStarted) });
            return true;
          }
          itemCount++;
          const itemStarted = now();
          try { await action(path); }
          catch (error) {
            failed = true; failureCount++;
            const parsed = z.uuid().safeParse(container === "manifests" ? path.replace(/\.json$/, "")
              : /^email-tests\/([^/]+)\//.exec(path)?.[1]);
            logOperational(stage === "signing" ? "signer.signFailed" : "signer.mailFailed", {
              stage, ...(parsed.success ? { correlationId: parsed.data } : {}), durationMs: Math.max(0, now() - itemStarted),
            }, error);
          }
        }
        continuation = page.continuationToken ?? undefined;
      } while (continuation);
      return failed;
    } catch (error) {
      failureCount++; throw error;
    } finally {
      logOperational("signer.phaseCompleted", { stage, itemCount, failureCount, durationMs: Math.max(0, now() - phaseStarted) });
    }
  }
  const id = (path: string) => z.uuid().parse(path.replace(/\.json$/, ""));
  let signingFailed = false;
  if (options.sign) {
    try { signingFailed = await phase("signing", "manifests", "", path => options.sign!(id(path)), started + 450000); }
    catch (error) { signingFailed = true; logOperational("signer.failed", { stage: "signing" }, error); }
  }
  // Finish all available signing work before any potentially slow/non-idempotent mail operation.
  const deadline = Math.min(now() + 90000, started + 540000);
  let mailFailed = false;
  try {
    mailFailed = await phase("email-test", "decisions", "email-tests/", path => {
      const match = /^email-tests\/([a-f0-9-]+)\/request\.json$/.exec(path);
      return match ? options.test(z.uuid().parse(match[1])) : Promise.resolve();
    }, deadline);
  } catch (error) { mailFailed = true; logOperational("signer.mailFailed", { stage: "email-test" }, error); }
  try {
    mailFailed = await phase("email", "manifests", "", path => options.notify(id(path)), deadline) || mailFailed;
  } catch (error) { mailFailed = true; logOperational("signer.mailFailed", { stage: "email" }, error); }
  return { signingFailed, mailFailed };
}
