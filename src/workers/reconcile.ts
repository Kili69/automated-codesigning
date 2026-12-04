import { createHash } from "node:crypto";
import { z } from "zod";
import type { ObjectStore } from "../cloud/store.js";
import { pendingAnalysisPath, pendingAnalysisPrefix } from "../cloud/static-analysis.js";
import type { WorkerEvent, WorkerEvents } from "./events.js";

export async function reconcileSigningPage(event: WorkerEvent, store: Pick<ObjectStore, "listPage">, events: Pick<WorkerEvents, "prepare">) {
  const source = event.source ?? "manifests";
  const page = await store.listPage(source === "manifests" ? "manifests" : "decisions",
    source === "manifests" ? "" : "email-tests/", 25, event.continuationToken);
  for (const path of page.paths) {
    const match = source === "manifests" ? /^([^/]+)\.json$/.exec(path) : /^email-tests\/([^/]+)\/request\.json$/.exec(path);
    if (!match && source === "email-tests") continue;
    const id = z.uuid().parse(match?.[1]);
    await (await events.prepare(source === "manifests" ? "signing-analysis" : "email-test", id))();
  }
  if (page.continuationToken) {
    const bytes = createHash("sha256").update(JSON.stringify([event.id, source, page.continuationToken])).digest();
    bytes[6] = (bytes[6]! & 0x0f) | 0x40; bytes[8] = (bytes[8]! & 0x3f) | 0x80;
    const hex = bytes.subarray(0, 16).toString("hex");
    const id = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    await (await events.prepare("signing-reconcile", id, { source, continuationToken: page.continuationToken }))();
  }
}

export async function adoptScheduledWork(store: Pick<ObjectStore, "listPage">, events: Pick<WorkerEvents, "prepare">) {
  let continuation: string | undefined;
  do {
    const page = await store.listPage("reports", pendingAnalysisPrefix, 25, continuation);
    for (const path of page.paths) {
      const id = z.uuid().parse(path.slice(pendingAnalysisPrefix.length, -5));
      if (path !== pendingAnalysisPath(id)) throw new Error("Invalid pending analysis path.");
      await (await events.prepare("analysis", id))();
    }
    continuation = page.continuationToken ?? undefined;
  } while (continuation);
  await (await events.prepare("signing-reconcile", "00000000-0000-4000-8000-000000000001", { source: "manifests" }))();
  await (await events.prepare("signing-reconcile", "00000000-0000-4000-8000-000000000002", { source: "email-tests" }))();
}
