import { BlobServiceClient, RestError } from "@azure/storage-blob";
import type { TokenCredential } from "@azure/identity";

export type Container = "uploads" | "manifests" | "reports" | "audit" | "decisions" | "signed" | "configuration";
export interface ObjectStore {
  /** Create only; an existing blob is a conflict, not permission to replace evidence. */
  put(container: Container, path: string, bytes: Buffer): Promise<void>;
  get(container: Container, path: string): Promise<Buffer>;
  list(container: Container, prefix: string, limit: number): Promise<string[]>;
  listPage(container: Container, prefix: string, limit: number, continuationToken?: string): Promise<{
    paths: string[]; continuationToken: string | null;
  }>;
  isReady(): Promise<boolean>;
}
export interface AnalysisLease {
  renew(): Promise<void>;
  release(): Promise<void>;
  remove(): Promise<void>;
}
export interface AnalysisStore extends ObjectStore {
  /** Tolerate an existing blob. Callers must read it back and validate its identity/content. */
  putIfAbsent(container: Container, path: string, bytes: Buffer): Promise<void>;
  tryLease(container: Container, path: string): Promise<AnalysisLease | undefined>;
}

export class BlobObjectStore implements AnalysisStore {
  private readonly client: BlobServiceClient;
  constructor(account: string, credential: TokenCredential) {
    this.client = new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential, {
      retryOptions: { maxTries: 1 },
    });
  }

  async put(container: Container, path: string, bytes: Buffer): Promise<void> {
    await this.client.getContainerClient(container).getBlockBlobClient(path).uploadData(bytes, {
      conditions: { ifNoneMatch: "*" },
      abortSignal: AbortSignal.timeout(15000),
      blobHTTPHeaders: { blobContentType: container === "uploads" || (container === "signed" && path.endsWith(".ps1"))
        ? "application/octet-stream" : "application/json" },
    });
  }

  async get(container: Container, path: string): Promise<Buffer> {
    return this.client.getContainerClient(container).getBlockBlobClient(path)
      .downloadToBuffer(0, undefined, { abortSignal: AbortSignal.timeout(15000) });
  }

  async putIfAbsent(container: Container, path: string, bytes: Buffer): Promise<void> {
    try { await this.put(container, path, bytes); }
    catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412
        || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
  }

  async tryLease(container: Container, path: string): Promise<AnalysisLease | undefined> {
    const blob = this.client.getContainerClient(container).getBlockBlobClient(path);
    const lease = blob.getBlobLeaseClient();
    try { await lease.acquireLease(60, { abortSignal: AbortSignal.timeout(15000) }); }
    catch (error) {
      if (error instanceof RestError && error.statusCode === 409 && error.code === "LeaseAlreadyPresent") return undefined;
      throw error;
    }
    return {
      renew: async () => { await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) }); },
      release: async () => { await lease.releaseLease({ abortSignal: AbortSignal.timeout(10000) }); },
      remove: async () => { await blob.delete({ conditions: { leaseId: lease.leaseId }, abortSignal: AbortSignal.timeout(15000) }); },
    };
  }

  async list(container: Container, prefix: string, limit: number): Promise<string[]> {
    const result: string[] = [];
    for await (const blob of this.client.getContainerClient(container).listBlobsFlat({
      prefix, abortSignal: AbortSignal.timeout(15000),
    })) {
      result.push(blob.name);
      if (result.length >= limit) break;
    }
    return result;
  }

  async isReady(): Promise<boolean> {
    for (const container of ["uploads", "manifests", "reports", "audit"] as const) {
      await this.client.getContainerClient(container).getProperties({ abortSignal: AbortSignal.timeout(10000) });
    }
    return true;
  }

  async listPage(container: Container, prefix: string, limit: number, continuationToken?: string) {
    const pages = this.client.getContainerClient(container).listBlobsFlat({
      prefix, abortSignal: AbortSignal.timeout(15000),
    }).byPage({ maxPageSize: limit, ...(continuationToken ? { continuationToken } : {}) });
    for await (const page of pages) {
      return {
        paths: page.segment.blobItems.map(blob => blob.name),
        continuationToken: page.continuationToken || null,
      };
    }
    return { paths: [], continuationToken: null };
  }
}

export function isMissingBlob(error: unknown): boolean {
  return error instanceof RestError && error.statusCode === 404;
}
