import { BlobServiceClient, RestError } from "@azure/storage-blob";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import type { AnalysisLease } from "../cloud/store.js";
import { logOperational } from "../operations.js";
import type { AnalysisQueue } from "../analysis/queue.js";

const workerEventKinds = ["email-test", "analysis", "signing-decision", "signing-analysis", "signing-reconcile"] as const;
export const workerEventSchema = z.object({
  kind: z.enum(workerEventKinds),
  id: z.uuid(),
  source: z.enum(["manifests", "email-tests"]).optional(),
  continuationToken: z.string().min(1).max(8192).optional(),
}).strict().refine(event => event.kind === "signing-reconcile" || (!event.source && !event.continuationToken));
export type WorkerEvent = z.infer<typeof workerEventSchema>;
export interface WorkerEventSink {
  prepare(kind: WorkerEvent["kind"], id: string): Promise<() => Promise<void>>;
}
export interface WorkerEventLease extends AnalysisLease {
  postpone(seconds: number): Promise<void>;
}
export interface WorkerEventRepository {
  put(event: WorkerEvent): Promise<void>;
  remove(event: WorkerEvent): Promise<void>;
  pending(): Promise<WorkerEvent[]>;
  claim(event: WorkerEvent): Promise<{ state: "missing" } | { state: "busy" } | { state: "claimed"; lease: WorkerEventLease }>;
  quarantine(event: WorkerEvent): Promise<void>;
}
const path = (event: WorkerEvent) => `pending/${event.kind}/${event.id}.json`;
const missing = (error: unknown) => error instanceof RestError && error.statusCode === 404;

export class BlobWorkerEvents implements WorkerEventRepository {
  private readonly container;
  private readonly continuations = new Map<WorkerEvent["kind"], string>();
  constructor(account: string, credential: TokenCredential,
    client = new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential, { retryOptions: { maxTries: 1 } })) {
    this.container = client.getContainerClient("worker-events");
  }
  async put(input: WorkerEvent) {
    const event = workerEventSchema.parse(input);
    const bytes = Buffer.from(JSON.stringify(event));
    if (bytes.length > 16384) throw new Error("Worker event too large.");
    try {
      await this.container.getBlockBlobClient(path(event)).uploadData(bytes, {
        conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(15000),
        blobHTTPHeaders: { blobContentType: "application/json" },
      });
    } catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412 || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
  }
  async remove(event: WorkerEvent) {
    await this.container.getBlobClient(path(workerEventSchema.parse(event))).deleteIfExists({ abortSignal: AbortSignal.timeout(15000) });
  }
  async pending() {
    const events: WorkerEvent[] = [];
    for (const kind of workerEventKinds) {
      const continuationToken = this.continuations.get(kind);
      const pages = this.container.listBlobsFlat({ prefix: `pending/${kind}/`, includeMetadata: true, abortSignal: AbortSignal.timeout(15000) })
        .byPage({ maxPageSize: 50, ...(continuationToken ? { continuationToken } : {}) });
      for await (const page of pages) {
        if (page.continuationToken) this.continuations.set(kind, page.continuationToken);
        else this.continuations.delete(kind);
        for (const item of page.segment.blobItems) {
          try {
            const deferred = item.metadata?.dispatchafter;
            if (deferred && Date.parse(z.iso.datetime().parse(deferred)) > Date.now()) continue;
            const match = /^pending\/([^/]+)\/([^/]+)\.json$/.exec(item.name);
            const key = workerEventSchema.parse({ kind: match?.[1], id: match?.[2] });
            events.push(await this.read(key));
          } catch (error) {
            if (!missing(error)) logOperational("web.requestFailed", {}, error);
          }
        }
        break;
      }
    }
    return events;
  }
  private async read(key: WorkerEvent) {
    const response = await this.container.getBlockBlobClient(path(key)).download(0, undefined, { abortSignal: AbortSignal.timeout(10000) });
    if (!response.readableStreamBody || (response.contentLength ?? Infinity) > 16384) throw new Error("Worker event too large or incomplete.");
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of response.readableStreamBody) {
      const bytes = Buffer.from(chunk); size += bytes.length;
      if (size > 16384) throw new Error("Worker event too large.");
      chunks.push(bytes);
    }
    if (size !== response.contentLength) throw new Error("Worker event incomplete.");
    const event = workerEventSchema.parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    if (path(event) !== path(key)) throw new Error("Worker event identity mismatch.");
    return event;
  }
  async claim(event: WorkerEvent): ReturnType<WorkerEventRepository["claim"]> {
    const blob = this.container.getBlockBlobClient(path(workerEventSchema.parse(event)));
    const lease = blob.getBlobLeaseClient();
    try {
      if (JSON.stringify(await this.read(event)) !== JSON.stringify(workerEventSchema.parse(event))) throw new Error("Worker event payload mismatch.");
      await lease.acquireLease(60, { abortSignal: AbortSignal.timeout(15000) });
    }
    catch (error) {
      if (missing(error)) return { state: "missing" };
      if (error instanceof RestError && error.statusCode === 409 && error.code === "LeaseAlreadyPresent") return { state: "busy" };
      throw error;
    }
    return { state: "claimed", lease: {
      renew: async () => { await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) }); },
      release: async () => { await lease.releaseLease({ abortSignal: AbortSignal.timeout(10000) }); },
      remove: async () => { await blob.delete({ conditions: { leaseId: lease.leaseId }, abortSignal: AbortSignal.timeout(15000) }); },
      postpone: async seconds => {
        const delay = z.number().int().min(1).max(604800).parse(seconds);
        await blob.setMetadata({ dispatchafter: new Date(Date.now() + delay * 1000).toISOString() },
          { conditions: { leaseId: lease.leaseId }, abortSignal: AbortSignal.timeout(10000) });
      },
    } };
  }
  async quarantine(event: WorkerEvent) {
    try {
      await this.container.getBlockBlobClient(`quarantine/${event.kind}/${event.id}.json`).uploadData(Buffer.from(JSON.stringify(event)),
        { conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(15000), blobHTTPHeaders: { blobContentType: "application/json" } });
    } catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412 || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
  }
  async bootstrapped(generation?: string) {
    return this.container.getBlockBlobClient(this.bootstrapPath(generation)).exists({ abortSignal: AbortSignal.timeout(10000) });
  }
  private bootstrapPath(generation?: string) {
    return generation ? `bootstrap/${z.uuid().parse(generation)}/completed` : "bootstrap/completed";
  }
  async bootstrap(action: () => Promise<void>, generation?: string) {
    const done = this.container.getBlockBlobClient(this.bootstrapPath(generation));
    if (await done.exists({ abortSignal: AbortSignal.timeout(10000) })) return;
    const lock = this.container.getBlockBlobClient("bootstrap/lock");
    try { await lock.uploadData(Buffer.alloc(0), { conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412 || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
    const lease = lock.getBlobLeaseClient();
    try { await lease.acquireLease(60, { abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (error instanceof RestError && error.statusCode === 409 && error.code === "LeaseAlreadyPresent") return;
      throw error;
    }
    let failure: unknown;
    let renewal = Promise.resolve();
    const timer = setInterval(() => {
      renewal = renewal.then(async () => { await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) }); })
        .catch(error => { failure = error; });
    }, 15000);
    timer.unref();
    try {
      if (await done.exists({ abortSignal: AbortSignal.timeout(10000) })) return;
      await action();
      await renewal;
      if (failure) throw failure;
      await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) });
      await done.uploadData(Buffer.from(new Date().toISOString()),
        { conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(10000) });
    } finally { clearInterval(timer); await renewal; await lease.releaseLease({ abortSignal: AbortSignal.timeout(10000) }); }
  }
}

export class WorkerEvents implements WorkerEventSink {
  private recovering = false;
  constructor(readonly repository: WorkerEventRepository, private readonly analysis: Pick<AnalysisQueue, "send">,
    private readonly signing: Pick<AnalysisQueue, "send">, private readonly component: "web" | "analysis" | "signer" = "web",
    private readonly enabled: () => Promise<boolean> = async () => true) {}
  private async send(event: WorkerEvent) {
    await (event.kind === "analysis" ? this.analysis : this.signing).send(event.kind === "analysis" ? event.id : JSON.stringify(event));
  }
  /**
   * Persist intent now and return a publisher to call after the business commit.
   * A send failure leaves recoverable outbox state; duplicate signals remain possible,
   * so consumers must claim the entry and revalidate the referenced business evidence.
   */
  async prepare(kind: WorkerEvent["kind"], id: string, page?: Pick<WorkerEvent, "source" | "continuationToken">) {
    if (!await this.enabled()) return async () => {};
    const event = workerEventSchema.parse({ kind, id, ...page });
    await this.repository.put(event);
    return async () => {
      try { await this.send(event); }
      catch (error) {
        logOperational(this.component === "web" ? "web.requestFailed" : this.component === "analysis" ? "analysis.retry" : "signer.failed",
          { correlationId: event.id }, error);
      }
    };
  }
  async recover() {
    if (!await this.enabled()) return;
    if (this.recovering) return;
    this.recovering = true;
    try {
      for (const event of await this.repository.pending()) {
        try { await this.send(event); }
        catch (error) { logOperational("web.requestFailed", { correlationId: event.id }, error); }
      }
    } finally { this.recovering = false; }
  }
  startRecovery(bootstrap?: () => Promise<void>): () => void {
    let running = false;
    const recover = () => {
      if (running) return;
      running = true;
      void (async () => { if (!await this.enabled()) return; await bootstrap?.(); await this.recover(); })()
        .catch(error => logOperational("web.requestFailed", {}, error)).finally(() => { running = false; });
    };
    const timer = setInterval(recover, 5 * 60_000); timer.unref(); recover();
    return () => clearInterval(timer);
  }
}

export function workerEventsEnabled(env: NodeJS.ProcessEnv): boolean {
  return z.enum(["true", "false"]).default("false").parse(env.WORKER_EVENT_TRIGGERS) === "true";
}
