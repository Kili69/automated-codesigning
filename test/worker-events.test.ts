import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { BlobServiceClient } from "@azure/storage-blob";
import type { AnalysisQueue, AnalysisMessage } from "../src/analysis/queue.js";
import { BlobWorkerEvents, WorkerEvents, type WorkerEvent, type WorkerEventRepository } from "../src/workers/events.js";
import { runSigningQueue } from "../src/workers/signing-queue.js";
import { adoptScheduledWork, reconcileSigningPage } from "../src/workers/reconcile.js";
import { pendingAnalysisPath } from "../src/cloud/static-analysis.js";

const key = (event: WorkerEvent) => `${event.kind}/${event.id}`;
class Repository implements WorkerEventRepository {
  readonly events = new Map<string, WorkerEvent>();
  readonly leases = new Set<string>();
  readonly quarantined: WorkerEvent[] = [];
  readonly postponed: number[] = [];
  failRenewal = false;
  async put(event: WorkerEvent) { if (!this.events.has(key(event))) this.events.set(key(event), event); }
  async remove(event: WorkerEvent) { this.events.delete(key(event)); }
  async pending() { return [...this.events.values()]; }
  async quarantine(event: WorkerEvent) { this.quarantined.push(event); }
  async claim(event: WorkerEvent): ReturnType<WorkerEventRepository["claim"]> {
    const id = key(event);
    if (!this.events.has(id)) return { state: "missing" };
    if (this.leases.has(id)) return { state: "busy" };
    this.leases.add(id);
    return { state: "claimed", lease: {
      renew: async () => { if (this.failRenewal) throw new Error("Synthetic lease loss."); },
      release: async () => { this.leases.delete(id); },
      remove: async () => { this.events.delete(id); this.leases.delete(id); },
      postpone: async seconds => { this.postponed.push(seconds); },
    } };
  }
}
class Queue implements AnalysisQueue {
  readonly messages: AnalysisMessage[] = [];
  readonly sent: string[] = [];
  readonly acknowledged: string[] = [];
  readonly deferred: number[] = [];
  readonly poison: string[] = [];
  unavailable = false;
  failAck = false;
  async send(text: string) {
    if (this.unavailable) throw new Error("Synthetic queue outage.");
    this.sent.push(text); this.messages.push({ id: randomUUID(), text, receipt: "r", attempts: 1 });
  }
  async receive() { return this.messages.shift(); }
  async complete(message: AnalysisMessage) {
    if (this.failAck) throw new Error("Synthetic acknowledgement loss.");
    this.acknowledged.push(message.id);
  }
  async defer(_message: AnalysisMessage, seconds = 30) { this.deferred.push(seconds); }
  async quarantine(message: AnalysisMessage) { this.poison.push(message.text); }
}

test("durable intents precede publication; a queue outage or producer crash is recovered without changing legacy UUID messages", async () => {
  const repository = new Repository(), analysis = new Queue(), signing = new Queue();
  const events = new WorkerEvents(repository, analysis, signing);
  const id = randomUUID();
  const publish = await events.prepare("analysis", id);
  assert.equal(repository.events.size, 1); assert.equal(analysis.sent.length, 0);
  analysis.unavailable = true;
  await publish();
  assert.equal(repository.events.size, 1);
  analysis.unavailable = false;
  const restarted = new WorkerEvents(repository, analysis, signing);
  await restarted.recover();
  assert.deepEqual(analysis.sent, [id]);
  const signerId = randomUUID();
  await restarted.prepare("signing-decision", signerId);
  await restarted.recover();
  assert.deepEqual(JSON.parse(signing.sent[0]!), { kind: "signing-decision", id: signerId });
  assert.equal(repository.events.size, 2, "publishing never acknowledges unprocessed business work");
});

test("web producers enable the durable event protocol from persisted settings without restarting the web process", async () => {
  const repository = new Repository(), analysis = new Queue(), signing = new Queue();
  let enabled = false;
  const events = new WorkerEvents(repository, analysis, signing, "web", async () => enabled);
  await (await events.prepare("analysis", randomUUID()))();
  await events.recover();
  assert.equal(repository.events.size, 0);
  assert.equal(analysis.sent.length, 0);
  enabled = true;
  const id = randomUUID();
  await (await events.prepare("analysis", id))();
  assert.equal(repository.events.size, 1);
  assert.deepEqual(analysis.sent, [id]);
});

test("duplicate signer messages cannot overlap, waiting work retains its intent and acknowledgement loss never repeats a completed action", async () => {
  const repository = new Repository(), queue = new Queue();
  const events = new WorkerEvents(repository, new Queue(), queue);
  const event: WorkerEvent = { kind: "signing-decision", id: randomUUID() };
  const publish = await events.prepare(event.kind, event.id);
  await publish(); await publish();
  let release!: () => void, entered!: () => void, calls = 0;
  const ready = new Promise<void>(resolve => { entered = resolve; });
  const hold = new Promise<void>(resolve => { release = resolve; });
  const first = runSigningQueue(queue, repository, async () => { calls++; entered(); await hold; return true; });
  await ready;
  await runSigningQueue(queue, repository, async () => { throw new Error("Duplicate must not execute."); });
  assert.deepEqual(queue.deferred, [60]);
  release(); await first;
  assert.equal(calls, 1); assert.equal(repository.events.size, 0);
  await publish();
  await runSigningQueue(queue, repository, async () => { throw new Error("Completed duplicate must only acknowledge."); });
  await (await events.prepare(event.kind, event.id))();
  await runSigningQueue(queue, repository, async () => false);
  assert.equal(repository.events.size, 1);
  assert.equal(queue.deferred.length, 2);
  assert.deepEqual(repository.postponed, [60]);
  await events.recover();
  const message = { ...queue.messages[0]! };
  queue.failAck = true;
  await assert.rejects(runSigningQueue(queue, repository, async () => { calls++; return true; }), /acknowledgement loss/);
  assert.equal(repository.events.size, 0);
  queue.failAck = false; queue.messages.push(message);
  await runSigningQueue(queue, repository, async () => { throw new Error("Never replay an acknowledged business action."); });
  assert.equal(calls, 2);
});

test("signer lease loss preserves work; repeated failures and malformed messages are quarantined instead of silently completed", async () => {
  const repository = new Repository(), queue = new Queue();
  const events = new WorkerEvents(repository, new Queue(), queue);
  const id = randomUUID();
  await (await events.prepare("email-test", id))();
  repository.failRenewal = true;
  await runSigningQueue(queue, repository, async () => true);
  assert.equal(repository.events.size, 1); assert.equal(queue.acknowledged.length, 0);
  repository.failRenewal = false;
  await events.recover(); queue.messages[0]!.attempts = 5;
  await runSigningQueue(queue, repository, async () => { throw new Error("Synthetic transport uncertainty."); });
  assert.equal(repository.events.size, 0); assert.equal(repository.quarantined.length, 1); assert.equal(queue.poison.length, 1);
  queue.messages.push({ id: randomUUID(), receipt: "r", text: JSON.stringify({ kind: "signing-decision", id, command: "untrusted" }), attempts: 5 });
  await runSigningQueue(queue, repository, async () => { throw new Error("Invalid input cannot authorize a signature."); });
  assert.equal(queue.poison.length, 2);
});

test("migration adopts all pending analyses; reconciliation pages durably fan out decisions and email tests with resumable cursors", async () => {
  const repository = new Repository(), analysis = new Queue(), signing = new Queue();
  const events = new WorkerEvents(repository, analysis, signing);
  const first = randomUUID(), second = randomUUID();
  await adoptScheduledWork({ async listPage(container, prefix, _limit, cursor) {
    assert.equal(container, "reports"); assert.equal(prefix, "analysis-pending/");
    return { paths: [pendingAnalysisPath(cursor ? second : first)], continuationToken: cursor ? null : "next" };
  } }, events);
  assert.deepEqual(analysis.sent, [first, second]);
  assert.equal(signing.sent.length, 2);
  const parent: WorkerEvent = { kind: "signing-reconcile", id: randomUUID(), source: "manifests" };
  const store = { async listPage(container: string, prefix: string, limit: number, cursor?: string) {
    assert.equal(container, "manifests"); assert.equal(prefix, ""); assert.equal(limit, 25); assert.equal(cursor, undefined);
    return { paths: [`${first}.json`], continuationToken: "opaque-token" };
  } };
  await reconcileSigningPage(parent, store, events);
  const next = [...repository.events.values()].find(event => event.continuationToken === "opaque-token");
  assert.ok(next); assert.notEqual(next.id, parent.id);
  await reconcileSigningPage(parent, store, events);
  assert.equal([...repository.events.values()].filter(event => event.continuationToken).length, 1, "retry uses the same durable next-page identity");
  await reconcileSigningPage({ kind: "signing-reconcile", id: randomUUID(), source: "email-tests", continuationToken: "mail-next" },
    { async listPage(container, prefix, _limit, cursor) {
      assert.equal(container, "decisions"); assert.equal(prefix, "email-tests/"); assert.equal(cursor, "mail-next");
      return { paths: [`email-tests/${second}/request.json`, `email-tests/${second}/result.json`], continuationToken: null };
    } }, events);
  assert.ok(repository.events.has(`email-test/${second}`));
});

test("real Blob SDK persists immutable intents, validates bounded payloads, uses leases and completes bootstrap only once", async t => {
  const objects = new Map<string, Buffer>(), leases = new Map<string, string>(), deferred = new Map<string, string>();
  let denyPut = false;
  const server = createServer(async (request, response) => {
    const url = new URL(request.url!, "http://localhost"), path = url.pathname, bytes = objects.get(path);
    response.setHeader("x-ms-request-id", "synthetic");
    const error = (status: number, code: string) => {
      response.writeHead(status, { "content-type": "application/xml", "x-ms-error-code": code });
      response.end(request.method === "HEAD" ? undefined : `<Error><Code>${code}</Code><Message>Synthetic failure</Message></Error>`);
    };
    if (request.method === "GET" && url.searchParams.get("comp") === "list") {
      const names = [...objects.keys()].filter(name => name.includes(`/worker-events/${url.searchParams.get("prefix")}`)).sort();
      const index = url.searchParams.get("marker") === "next" ? 1 : 0;
      const name = names[index];
      response.writeHead(200, { "content-type": "application/xml" });
      response.end(`<EnumerationResults><Blobs>${name ? `<Blob><Name>${name.split("/worker-events/")[1]}</Name><Properties><Last-Modified>Wed, 01 Jan 2025 00:00:00 GMT</Last-Modified><Etag>"synthetic"</Etag><Content-Length>${objects.get(name)!.length}</Content-Length><BlobType>BlockBlob</BlobType></Properties>${deferred.has(name) ? `<Metadata><dispatchafter>${deferred.get(name)}</dispatchafter></Metadata>` : ""}</Blob>` : ""}</Blobs><NextMarker>${index === 0 && names.length > 1 ? "next" : ""}</NextMarker></EnumerationResults>`);
      return;
    }
    if (request.method === "PUT" && url.searchParams.get("comp") === "lease") {
      if (!bytes) { error(404, "BlobNotFound"); return; }
      const action = request.headers["x-ms-lease-action"], held = leases.get(path);
      const id = String(request.headers["x-ms-lease-id"] ?? request.headers["x-ms-proposed-lease-id"]);
      if ((action === "acquire" && held) || (action !== "acquire" && held !== id)) { error(409, "LeaseAlreadyPresent"); return; }
      if (action === "release") leases.delete(path); else leases.set(path, id);
      response.writeHead(action === "acquire" ? 201 : 200, { "x-ms-lease-id": id }); response.end(); return;
    }
    if (request.method === "PUT" && url.searchParams.get("comp") === "metadata") {
      if (leases.get(path) !== request.headers["x-ms-lease-id"]) { error(412, "LeaseIdMismatchWithBlobOperation"); return; }
      deferred.set(path, String(request.headers["x-ms-meta-dispatchafter"]));
      response.writeHead(200, { etag: '"synthetic"' }); response.end(); return;
    }
    if (request.method === "PUT") {
      if (denyPut) { error(409, "ContainerBeingDeleted"); return; }
      if (bytes && request.headers["if-none-match"] === "*") { error(412, "ConditionNotMet"); return; }
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      objects.set(path, Buffer.concat(chunks));
      response.writeHead(201, { etag: '"synthetic"' }); response.end(); return;
    }
    if (!bytes) { error(404, "BlobNotFound"); return; }
    if (request.method === "DELETE") {
      if (leases.has(path) && leases.get(path) !== request.headers["x-ms-lease-id"]) { error(412, "LeaseIdMismatchWithBlobOperation"); return; }
      objects.delete(path); leases.delete(path); response.writeHead(202); response.end(); return;
    }
    response.writeHead(200, { etag: '"synthetic"', "content-type": "application/json", "content-length": bytes.length });
    response.end(request.method === "HEAD" ? undefined : bytes);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections(); }));
  const client = new BlobServiceClient(`http://127.0.0.1:${(server.address() as AddressInfo).port}/account`,
    undefined, { retryOptions: { maxTries: 1 } });
  const credential = { async getToken() { return null; } };
  const repository = new BlobWorkerEvents("synthetic", credential, client);
  const event: WorkerEvent = { kind: "signing-reconcile", id: randomUUID(), source: "manifests", continuationToken: "opaque-token" };
  await repository.put(event); await repository.put(event);
  assert.deepEqual(await repository.pending(), [event]);
  await assert.rejects(repository.claim({ ...event, continuationToken: "tampered" }), /payload mismatch/);
  const claim = await repository.claim(event);
  assert.equal(claim.state, "claimed");
  if (claim.state !== "claimed") throw new Error("Expected actual Blob lease.");
  assert.deepEqual(await repository.claim(event), { state: "busy" });
  await claim.lease.renew(); await claim.lease.release();
  const other: WorkerEvent = { kind: "email-test", id: randomUUID() };
  await repository.put(other);
  const secondPage: WorkerEvent = { kind: "signing-reconcile", id: randomUUID(), source: "email-tests" };
  await repository.put(secondPage);
  const firstRecovery = await repository.pending(), nextRecovery = await repository.pending();
  assert.equal(firstRecovery.length, 2); assert.equal(nextRecovery.length, 2);
  assert.ok(firstRecovery.some(event => event.kind === "email-test"));
  assert.ok(nextRecovery.some(event => event.kind === "email-test"), "email-test recovery is never starved by other task kinds");
  assert.notDeepEqual(firstRecovery.find(event => event.kind === "signing-reconcile"), nextRecovery.find(event => event.kind === "signing-reconcile"));
  const held = await repository.claim(event);
  if (held.state !== "claimed") throw new Error("Expected reacquired lease.");
  await held.lease.postpone(604800);
  const delayedPages = [...await repository.pending(), ...await repository.pending()];
  assert.ok(!delayedPages.some(value => value.id === event.id), "recovery must not wake a task before its durable Retry-After, on any page");
  await repository.quarantine(event); await repository.quarantine(event); await held.lease.remove();
  assert.deepEqual(await repository.claim(event), { state: "missing" });
  const otherPath = `/account/worker-events/pending/email-test/${other.id}.json`;
  objects.set(otherPath, Buffer.alloc(16385));
  await assert.rejects(repository.claim(other), /too large/);
  denyPut = true;
  await assert.rejects(repository.put({ kind: "analysis", id: randomUUID() }), /Synthetic failure/);
  denyPut = false;
  let bootstraps = 0;
  await assert.rejects(repository.bootstrap(async () => { bootstraps++; throw new Error("Migration interrupted."); }), /Migration interrupted/);
  assert.equal(objects.has("/account/worker-events/bootstrap/completed"), false);
  await repository.bootstrap(async () => { bootstraps++; });
  await new BlobWorkerEvents("synthetic", credential, client).bootstrap(async () => { throw new Error("Do not repeat adopted work."); });
  assert.equal(bootstraps, 2);
  const generation = randomUUID();
  assert.equal(await repository.bootstrapped(generation), false);
  await repository.bootstrap(async () => { bootstraps++; }, generation);
  await repository.bootstrap(async () => { throw new Error("Do not repeat this migration generation."); }, generation);
  assert.equal(await repository.bootstrapped(generation), true);
  assert.equal(bootstraps, 3, "a newly managed activation has its own durable adoption marker");
  await assert.rejects(repository.bootstrap(async () => {}, "../untrusted"));
});
