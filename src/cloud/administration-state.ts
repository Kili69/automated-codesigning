import { BlobServiceClient, RestError } from "@azure/storage-blob";
import type { TokenCredential } from "@azure/identity";
import type { z } from "zod";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { logOperational } from "../operations.js";

export function canonicalAdministrationValue(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalAdministrationValue).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, item]) => `${JSON.stringify(key)}:${canonicalAdministrationValue(item)}`).join(",")}}`;
  return JSON.stringify(value) ?? "null";
}

export interface AdministrationState<T> {
  read(): Promise<T | null>;
  exclusive<R>(action: (current: T | null, save: (value: T) => Promise<void>, verify: () => Promise<void>) => Promise<R>): Promise<R | undefined>;
}

export class BlobAdministrationState<T> implements AdministrationState<T> {
  protected readonly container;
  private readonly blob;
  constructor(account: string, credential: TokenCredential, name: string, private readonly schema: z.ZodType<T>,
    client = new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential, { retryOptions: { maxTries: 1 } })) {
    this.container = client.getContainerClient("configuration");
    this.blob = this.container.getBlockBlobClient(name);
  }
  async read(): Promise<T | null> {
    let response;
    try { response = await this.blob.download(0, undefined, { abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (error instanceof RestError && error.statusCode === 404 && error.code === "BlobNotFound") return null;
      throw error;
    }
    if (!response.readableStreamBody || (response.contentLength ?? Infinity) > 65536) {
      throw new AdministrationUnavailableError("Administrationszustand ist zu gross oder unvollstaendig.");
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of response.readableStreamBody) {
      const bytes = Buffer.from(chunk); size += bytes.length;
      if (size > 65536) throw new AdministrationUnavailableError("Administrationszustand ist zu gross oder unvollstaendig.");
      chunks.push(bytes);
    }
    if (size !== response.contentLength) throw new AdministrationUnavailableError("Administrationszustand ist zu gross oder unvollstaendig.");
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return value === null ? null : this.schema.parse(value);
  }
  async exclusive<R>(action: (current: T | null, save: (value: T) => Promise<void>, verify: () => Promise<void>) => Promise<R>): Promise<R | undefined> {
    // Scanner updates and worker reconfiguration must not modify the same job concurrently.
    const lock = this.container.getBlockBlobClient("administration-operations.lock");
    try { await lock.uploadData(Buffer.alloc(0), { conditions: { ifNoneMatch: "*" }, abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (!(error instanceof RestError && (error.statusCode === 412 || (error.statusCode === 409 && error.code === "BlobAlreadyExists")))) throw error;
    }
    const lease = lock.getBlobLeaseClient();
    try { await lease.acquireLease(60, { abortSignal: AbortSignal.timeout(10000) }); }
    catch (error) {
      if (error instanceof RestError && error.statusCode === 409 && error.code === "LeaseAlreadyPresent") return undefined;
      throw error;
    }
    let renewal = Promise.resolve();
    let failure: unknown;
    const timer = setInterval(() => {
      renewal = renewal.then(async () => { if (!failure) await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) }); })
        .catch(error => { failure = error; logOperational("web.requestFailed", {}, error); });
    }, 15000);
    timer.unref();
    const verify = async () => {
      await renewal;
      if (failure) throw failure;
      await lease.renewLease({ abortSignal: AbortSignal.timeout(10000) });
    };
    try {
      return await action(await this.read(), async value => {
        await verify();
        await this.blob.uploadData(Buffer.from(JSON.stringify(this.schema.parse(value))), {
          abortSignal: AbortSignal.timeout(10000), blobHTTPHeaders: { blobContentType: "application/json" },
        });
      }, verify);
    } finally {
      clearInterval(timer); await renewal;
      await lease.releaseLease({ abortSignal: AbortSignal.timeout(10000) });
    }
  }
}
