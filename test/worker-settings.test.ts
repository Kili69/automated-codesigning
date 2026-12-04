import assert from "node:assert/strict";
import { test } from "node:test";
import { randomUUID } from "node:crypto";
import type { CloudActor } from "../src/cloud/auth.js";
import type { AnalysisStore, Container } from "../src/cloud/store.js";
import { WorkerAdministration, type WorkerAdministrationRepository, type WorkerAdministrationState,
  type WorkerAdministrationBackend, type WorkerBaseline } from "../src/cloud/worker-administration.js";
import { AzureWorkerAdministration } from "../src/cloud/worker-azure.js";
import { AdministrationUnavailableError } from "../src/cloud/admin-errors.js";
import { workerSettingsRequestSchema, type WorkerSettings } from "../src/worker-settings-models.js";
import { z } from "zod";
import { once } from "node:events";
import { createServer } from "node:http";
import { BlobServiceClient } from "@azure/storage-blob";
import { BlobAdministrationState } from "../src/cloud/administration-state.js";

const actor: CloudActor = { tenantId: "11111111-1111-4111-8111-111111111111",
  objectId: "22222222-2222-4222-8222-222222222222", roles: ["Administrator"] };
const base: WorkerBaseline = { analysis: "a".repeat(64), signing: "b".repeat(64),
  analysisTrigger: "c".repeat(64), signingTrigger: "d".repeat(64), signerEnabled: true };
class Repository implements WorkerAdministrationRepository {
  state: WorkerAdministrationState | null = null;
  locked = false;
  requests = 0;
  failSave = false;
  async read() { return structuredClone(this.state); }
  async exclusive<T>(action: (state: WorkerAdministrationState | null, save: (state: WorkerAdministrationState) => Promise<void>, verify: () => Promise<void>) => Promise<T>) {
    if (this.locked) return undefined;
    this.locked = true;
    try { return await action(await this.read(), async state => {
      if (this.failSave) throw new Error("state unavailable");
      this.state = structuredClone(state);
    }, async () => {}); } finally { this.locked = false; }
  }
  async enter() { this.requests++; return async () => { this.requests--; }; }
  async hasRequests() { return this.requests > 0; }
}
class Store implements AnalysisStore {
  objects = new Map<string, Buffer>();
  failAudit = false;
  async put(container: Container, path: string, value: Buffer) { this.objects.set(`${container}/${path}`, Buffer.from(value)); }
  async putIfAbsent(container: Container, path: string, value: Buffer) {
    if (this.failAudit) throw new Error("audit unavailable");
    if (!this.objects.has(`${container}/${path}`)) await this.put(container, path, value);
  }
  async get(container: Container, path: string) {
    const result = this.objects.get(`${container}/${path}`);
    if (!result) throw new Error("missing");
    return result;
  }
  async list() { return []; }
  async listPage() { return { paths: [], continuationToken: null }; }
  async isReady() { return true; }
  async tryLease() { return undefined; }
}
function fixture() {
  const repository = new Repository(), store = new Store(), calls: string[] = [];
  let current: WorkerSettings = { mode: "schedule", intervalSeconds: 60 };
  let failure: string | undefined, idle = true, canChange = true;
  const step = (name: string) => { calls.push(name); if (failure === name) throw new AdministrationUnavailableError(`${name} unavailable`); return true; };
  const backend: WorkerAdministrationBackend = {
    async inspect() { return { current, revision: "f".repeat(64), base, canChange, reason: canChange ? null : "permissions missing" }; },
    async pause() { return step("pause"); },
    async idle() { calls.push("idle"); return idle; },
    async prepare() { return step("prepare"); },
    async adopt() { return step("adopt"); },
    async configure(_base, target, protocol) { step(`configure:${protocol}`); current = target; return true; },
    async verify() { return step("verify"); },
  };
  const service = new WorkerAdministration(backend, repository, store);
  const start = async (target: WorkerSettings) => service.start({ ...target, revision: (await service.read()).revision, confirmed: true }, actor);
  return { repository, store, backend, service, calls, start,
    fail(name?: string) { failure = name; }, idle(value: boolean) { idle = value; }, permitted(value: boolean) { canChange = value; } };
}
async function complete(service: WorkerAdministration) {
  for (let count = 0; count < 10; count++) {
    await service.reconcile();
    const operation = (await service.read()).operation;
    if (operation?.phase === "completed" || operation?.blocked) return operation;
  }
  throw new Error("Worker operation did not terminate.");
}
test("event migration drains admitted requests, persists every phase and survives a web-process restart", async () => {
  const value = fixture();
  const release = await value.service.admit();
  const started = await value.start({ mode: "event", intervalSeconds: 120 });
  assert.equal(started.operation?.phase, "pausing");
  assert.equal("base" in started.operation!, false);
  await assert.rejects(value.service.admit(), /Schreibzugriffe/);
  await assert.rejects(value.start({ mode: "schedule", intervalSeconds: 60 }), /bereits/);
  await value.service.reconcile(); await value.service.reconcile();
  assert.equal(value.repository.state?.operation?.phase, "draining");
  assert.deepEqual(value.calls, ["pause"]);
  await release();
  value.idle(false); await value.service.reconcile();
  assert.equal(value.repository.state?.operation?.phase, "draining");
  value.idle(true);
  const restarted = new WorkerAdministration(value.backend, value.repository, value.store);
  assert.equal((await complete(restarted))?.phase, "completed");
  assert.equal(await restarted.protocolEnabled(), true);
  assert.equal(value.repository.state?.adoptionRequired, false);
  assert.deepEqual(value.calls, ["pause", "idle", "idle", "prepare", "adopt", "configure:true", "verify"]);
  const next = await restarted.admit(); await next();
  assert.ok([...value.store.objects.keys()].some(path => path.includes("completed")));
});
test("scheduled intervals use native schedules without provisioning; returning to schedules retains the enabled outbox protocol", async () => {
  const value = fixture();
  await value.start({ mode: "schedule", intervalSeconds: 120 });
  await complete(value.service);
  assert.deepEqual(value.calls, ["pause", "idle", "configure:false", "verify"]);
  assert.equal(await value.service.protocolEnabled(), false);
  await value.start({ mode: "event", intervalSeconds: 120 }); await complete(value.service);
  value.calls.length = 0;
  await value.start({ mode: "schedule", intervalSeconds: 60 }); await complete(value.service);
  assert.deepEqual(value.calls, ["pause", "idle", "configure:true", "verify"]);
  assert.equal(await value.service.protocolEnabled(), true, "returning to schedules never abandons durable queue work");
});
test("unconfirmed changes remain paused and can be resumed or changed to a controlled scheduled recovery", async () => {
  const value = fixture();
  value.fail("adopt");
  await value.start({ mode: "event", intervalSeconds: 60 });
  assert.equal((await complete(value.service))?.blocked, true);
  assert.equal(value.repository.state?.adoptionRequired, true);
  assert.equal(await value.service.protocolEnabled(), true);
  const before = value.calls.length; await value.service.reconcile();
  assert.equal(value.calls.length, before, "blocked operations never retry a cloud mutation silently");
  await assert.rejects(value.service.assertWritable(), /Schreibzugriffe/);
  value.fail();
  await value.start({ mode: "schedule", intervalSeconds: 120 });
  assert.equal((await complete(value.service))?.phase, "completed");
  assert.ok(value.calls.includes("configure:true"));
  assert.equal(value.repository.state?.adoptionRequired, false);
});
test("invalid intervals, stale revisions, missing permissions/audit and shared-operation contention cannot mutate Azure", async () => {
  const value = fixture();
  for (const intervalSeconds of [30, 59, 90, 119, 121, "60", null]) {
    assert.equal(workerSettingsRequestSchema.safeParse({ mode: "schedule", intervalSeconds, revision: "a".repeat(64), confirmed: true }).success, false);
  }
  await assert.rejects(value.service.start({ mode: "schedule", intervalSeconds: 60, revision: "0".repeat(64), confirmed: true }, actor), /inzwischen/);
  value.permitted(false); await assert.rejects(value.start({ mode: "event", intervalSeconds: 60 }), /permissions/);
  value.permitted(true); value.store.failAudit = true;
  await assert.rejects(value.start({ mode: "event", intervalSeconds: 60 }), /audit/);
  value.store.failAudit = false; value.repository.locked = true;
  await assert.rejects(value.start({ mode: "event", intervalSeconds: 60 }), /gesperrt/);
  value.repository.locked = false;
  value.service.beforeStart = async () => { throw new Error("scanner update active"); };
  await assert.rejects(value.start({ mode: "event", intervalSeconds: 60 }), /scanner update/);
  assert.equal(value.repository.state, null);
  assert.deepEqual(value.calls, []);
});

function azureFixture() {
  const group = `/subscriptions/${actor.tenantId}/resourceGroups/test`, suffix = "123456abcdef";
  const resource = (provider: string, name: string) => `${group}/providers/${provider}/${name}`;
  const owner = `codesigning-${suffix}`;
  const webPrincipal = actor.objectId, analysisPrincipal = randomUUID(), signingPrincipal = randomUUID();
  const analysisClient = randomUUID(), signingClient = randomUUID();
  const analysisIdentity = resource("Microsoft.ManagedIdentity/userAssignedIdentities", `id-analysis-${suffix}`);
  const signingIdentity = resource("Microsoft.ManagedIdentity/userAssignedIdentities", `id-signing-${suffix}`);
  const appId = resource("Microsoft.Web/sites", `app-cs-${suffix}`), storageId = resource("Microsoft.Storage/storageAccounts", "stexample");
  const makeJob = (kind: "analysis" | "signing") => {
    const image = `crcs${suffix}.azurecr.io/${kind === "analysis" ? "pssa-worker" : "signer"}@sha256:${"a".repeat(64)}`;
    const env: { name: string; value?: string; secretRef?: string }[] = [
      { name: "AZURE_STORAGE_ACCOUNT", value: "stexample" }, { name: "AZURE_CLIENT_ID", value: kind === "analysis" ? analysisClient : signingClient },
      { name: "SIGNING_ENABLED", value: "true" }, { name: "WORKER_EVENT_TRIGGERS", value: "false" },
      { name: "OTHER_SETTING", secretRef: "keep-secret-reference" },
    ];
    return {
      id: resource("Microsoft.App/jobs", `job-${kind === "analysis" ? "pssa" : "signing"}-${suffix}`),
      tags: { CodeSigningOwner: owner, CodeSigningScannerProtocol: "1", CodeSigningScannerImage: image, custom: "preserve" },
      etag: '"original"',
      identity: { type: "UserAssigned", userAssignedIdentities: {
        [resource("Microsoft.ManagedIdentity/userAssignedIdentities", `id-${kind}-extra`)]: {},
        [kind === "analysis" ? analysisIdentity : signingIdentity]: {},
      } },
      properties: {
        provisioningState: "Succeeded", environmentId: resource("Microsoft.App/managedEnvironments", `cae-cs-${suffix}`),
        configuration: { triggerType: "Schedule", scheduleTriggerConfig: { cronExpression: "* * * * *", parallelism: 1, replicaCompletionCount: 1 },
          replicaRetryLimit: 0, replicaTimeout: 3600, registries: [{ identity: analysisIdentity, server: `crcs${suffix}.azurecr.io` }] } as Record<string, unknown>,
        template: { containers: [{ name: kind, image, resources: { cpu: 1, memory: "2Gi" }, env }] },
      },
    };
  };
  const analysis = makeJob("analysis"), signing = makeJob("signing"), store = new Store();
  const resources = new Map<string, unknown>([
    [group, { tags: { CodeSigningOwner: owner } }],
    [analysis.id, analysis], [signing.id, signing],
    [appId, { id: appId, tags: { CodeSigningOwner: owner }, identity: { principalId: webPrincipal } }],
    [`${appId}/config/web`, { properties: { alwaysOn: true } }],
    [storageId, { id: storageId, tags: { CodeSigningOwner: owner } }],
    [analysisIdentity, { id: analysisIdentity, properties: { principalId: analysisPrincipal, clientId: analysisClient } }],
    [signingIdentity, { id: signingIdentity, properties: { principalId: signingPrincipal, clientId: signingClient } }],
  ]);
  const mutations: { path: string; method: string; body: unknown }[] = [];
  const grants: { properties: { scope: string; principalId: string; roleDefinitionId: string } }[] = [];
  let live = false, foreignPage = false, missingPermission = false, lostPatch = false;
  const transport: typeof fetch = async (input, options) => {
    const url = new URL(String(input)), method = options?.method ?? "GET", path = url.pathname;
    assert.equal(url.origin, "https://management.azure.com");
    if (method === "GET") {
      if (path.endsWith("/permissions")) return Response.json({ value: [{ actions: missingPermission ? [] : ["*"], notActions: [] }] });
      if (path.endsWith("/executions")) return Response.json({ value: [{ properties: { status: live ? "Running" : "Succeeded" } }] });
      if (path.endsWith("/roleAssignments")) return Response.json({ value: grants,
        ...(foreignPage ? { nextLink: "https://attacker.invalid/steal" } : {}) });
      const value = resources.get(path);
      return value ? Response.json(value) : new Response(null, { status: 404 });
    }
    const body: unknown = JSON.parse(String(options?.body));
    mutations.push({ path, method, body });
    if (method === "PATCH") {
      const update = z.object({ properties: z.object({ configuration: z.record(z.string(), z.unknown()),
        template: z.object({ containers: z.array(z.object({ env: z.array(z.object({
          name: z.string(), value: z.string().optional(), secretRef: z.string().optional(),
        })) }).passthrough()) }).optional() }) }).parse(body);
      const job = path === analysis.id ? analysis : signing;
      assert.equal(path === analysis.id || path === signing.id, true);
      assert.equal(new Headers(options?.headers).get("If-Match"), job.etag);
      job.properties.configuration = Object.fromEntries(Object.entries(update.properties.configuration).filter(([, value]) => value !== null));
      if (update.properties.template) {
        job.properties.template.containers[0]!.env = update.properties.template.containers[0]!.env.map(value => ({
          name: value.name, ...(value.value === undefined ? {} : { value: value.value }), ...(value.secretRef === undefined ? {} : { secretRef: value.secretRef }),
        }));
      }
      if (lostPatch) { lostPatch = false; throw new Error("response lost after Azure accepted patch"); }
      return Response.json(job);
    }
    assert.equal(method, "PUT");
    if (path.includes("/roleAssignments/")) {
      const grant = z.object({ properties: z.object({ principalId: z.string(), roleDefinitionId: z.string() }) }).parse(body);
      grants.push({ properties: { ...grant.properties, scope: path.split("/providers/Microsoft.Authorization/")[0]! } });
    } else resources.set(path, body);
    return Response.json(body);
  };
  const backend = new AzureWorkerAdministration({ subscriptionId: actor.tenantId, resourceGroupName: "test", storageAccount: "stexample" },
    { async getToken() { return { token: "synthetic-token", expiresOnTimestamp: Date.now() + 60000 }; } }, store,
    { async prepare() { return async () => {}; } },
    { async bootstrap(action) { await action(); }, async bootstrapped() { return true; } }, transport);
  return { backend, resources, analysis, signing, mutations, grants, webPrincipal, analysisPrincipal, signingPrincipal,
    live(value: boolean) { live = value; }, foreignPage(value: boolean) { foreignPage = value; },
    missingPermission(value: boolean) { missingPermission = value; }, losePatch() { lostPatch = true; } };
}
test("Azure rollout preserves immutable images, identity, registry, secrets and tags; changes only triggers and protocol settings", async () => {
  const value = azureFixture(), initial = structuredClone([value.analysis, value.signing]);
  const before = await value.backend.inspect(60);
  assert.deepEqual(before.current, { mode: "schedule", intervalSeconds: 60 });
  value.losePatch();
  await assert.rejects(value.backend.pause(before.base), /response lost/);
  await settle(() => value.backend.pause(before.base));
  value.live(true); assert.equal(await value.backend.idle(before.base), false);
  value.live(false); assert.equal(await value.backend.idle(before.base), true);
  const target: WorkerSettings = { mode: "event", intervalSeconds: 120 };
  await settle(() => value.backend.configure(before.base, target, true));
  assert.equal(await value.backend.verify(before.base, target, true), true);
  const patchCount = value.mutations.length;
  assert.equal(await value.backend.configure(before.base, target, true), true);
  assert.equal(value.mutations.length, patchCount, "readback prevents duplicate restarts/reconfiguration");
  for (const [index, job] of [value.analysis, value.signing].entries()) {
    assert.deepEqual(job.tags, initial[index]!.tags);
    assert.deepEqual(job.identity, initial[index]!.identity);
    assert.equal(job.properties.template.containers[0]!.image, initial[index]!.properties.template.containers[0]!.image);
    assert.deepEqual(job.properties.configuration.registries, initial[index]!.properties.configuration.registries);
    assert.deepEqual(job.properties.template.containers[0]!.env.find(env => env.name === "OTHER_SETTING"),
      initial[index]!.properties.template.containers[0]!.env.find(env => env.name === "OTHER_SETTING"));
    const config = z.object({ eventTriggerConfig: z.object({ scale: z.object({
      minExecutions: z.literal(0), maxExecutions: z.literal(1), pollingInterval: z.literal(60),
      rules: z.array(z.object({ identity: z.string(), metadata: z.object({ queueLengthStrategy: z.literal("visibleonly"), queueName: z.string() }) })),
    }) }) }).parse(job.properties.configuration);
    assert.equal(config.eventTriggerConfig.scale.rules[0]!.metadata.queueName, index === 0 ? "code-analysis" : "code-signing");
    assert.ok(config.eventTriggerConfig.scale.rules[0]!.identity.endsWith(`/id-${index === 0 ? "analysis" : "signing"}-123456abcdef`));
  }
  const after = await value.backend.inspect(120);
  assert.deepEqual(after.current, target);
});
test("web provisioning creates only private coordination resources and the eight fixed grants; existing rights are reused", async () => {
  const value = azureFixture(), before = await value.backend.inspect(60);
  for (let count = 0; !await value.backend.prepare(before.base); count++) assert.ok(count < 15);
  assert.equal(value.grants.length, 8);
  assert.equal(value.mutations.filter(change => change.path.includes("/containers/")).length, 4,
    "one outbox container plus its three grants");
  assert.ok(value.grants.every(grant => [value.webPrincipal, value.analysisPrincipal, value.signingPrincipal].includes(grant.properties.principalId)));
  assert.ok(value.grants.every(grant => /\/(?:containers\/worker-events|queues\/code-(?:analysis|signing|signing-poison))$/.test(grant.properties.scope)));
  const count = value.mutations.length;
  assert.equal(await value.backend.prepare(before.base), true);
  assert.equal(value.mutations.length, count);
  value.foreignPage(true);
  await assert.rejects(value.backend.prepare(before.base), /Folgeseite/);
});
test("missing rights and concurrent resource changes fail closed; an inactive signer is never enabled", async () => {
  const value = azureFixture();
  value.missingPermission(true);
  assert.equal((await value.backend.inspect(60)).canChange, false);
  value.missingPermission(false);
  const before = await value.backend.inspect(60);
  await assert.rejects(value.backend.pause(before.base, async () => { throw new Error("management lease lost"); }), /lease lost/);
  assert.equal(value.mutations.length, 0, "a lost management lease fences every Azure mutation");
  value.analysis.tags.custom = "external-change";
  await assert.rejects(value.backend.pause(before.base), /parallel/);
  assert.equal(value.mutations.length, 0);
  const disabled = azureFixture();
  disabled.signing.properties.template.containers[0]!.env.find(env => env.name === "SIGNING_ENABLED")!.value = "false";
  const snapshot = await disabled.backend.inspect(60);
  assert.equal(snapshot.base.signerEnabled, false);
  await settle(() => disabled.backend.pause(snapshot.base));
  const target: WorkerSettings = { mode: "schedule", intervalSeconds: 120 };
  await settle(() => disabled.backend.configure(snapshot.base, target, false));
  assert.equal(disabled.analysis.properties.configuration.triggerType, "Schedule");
  assert.equal(disabled.signing.properties.configuration.triggerType, "Manual");
  assert.equal(await disabled.backend.verify(snapshot.base, target, false), true);
});
async function settle(action: () => Promise<boolean>) {
  for (let count = 0; count < 10; count++) { if (await action()) return; }
  throw new Error("Azure configuration did not settle.");
}

test("scanner and worker Blob states share one real lease and reject malformed stored state", async context => {
  const objects = new Map<string, Buffer>(), leases = new Map<string, string>();
  const server = createServer(async (request, response) => {
    const url = new URL(request.url!, "http://localhost"), path = url.pathname;
    const error = (status: number, code: string) => {
      response.writeHead(status, { "x-ms-error-code": code, "content-type": "application/xml" });
      response.end(`<Error><Code>${code}</Code><Message>Synthetic failure</Message></Error>`);
    };
    if (url.searchParams.get("comp") === "lease") {
      const action = request.headers["x-ms-lease-action"];
      if (action === "acquire") {
        if (leases.has(path)) { error(409, "LeaseAlreadyPresent"); return; }
        const lease = String(request.headers["x-ms-proposed-lease-id"]);
        leases.set(path, lease); response.writeHead(201, { "x-ms-lease-id": lease }); response.end(); return;
      }
      if (leases.get(path) !== request.headers["x-ms-lease-id"]) { error(412, "LeaseIdMismatchWithBlobOperation"); return; }
      if (action === "release") leases.delete(path);
      response.writeHead(200); response.end(); return;
    }
    const bytes = objects.get(path);
    if (request.method === "PUT") {
      if (bytes && request.headers["if-none-match"] === "*") { error(412, "ConditionNotMet"); return; }
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      objects.set(path, Buffer.concat(chunks));
      response.writeHead(201, { etag: '"state"' }); response.end(); return;
    }
    if (!bytes) { error(404, "BlobNotFound"); return; }
    response.writeHead(200, { etag: '"state"', "content-type": "application/json", "content-length": bytes.length });
    response.end(bytes);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  context.after(() => new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections(); }));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing test listener.");
  const client = new BlobServiceClient(`http://127.0.0.1:${address.port}/account`, undefined, { retryOptions: { maxTries: 1 } });
  const credential = { async getToken() { return null; } };
  const schema = z.object({ id: z.string() }).strict();
  const scanner = new BlobAdministrationState("synthetic", credential, "scanner.json", schema, client);
  const workers = new BlobAdministrationState("synthetic", credential, "workers.json", schema, client);
  assert.equal(await scanner.read(), null);
  let release!: () => void, entered!: () => void;
  const ready = new Promise<void>(resolve => { entered = resolve; }), held = new Promise<void>(resolve => { release = resolve; });
  const first = scanner.exclusive(async (_current, save) => { entered(); await held; await save({ id: "scanner" }); return true; });
  await ready;
  assert.equal(await workers.exclusive(async () => { throw new Error("Workers must not run concurrently with scanner management."); }), undefined);
  release(); await first;
  await workers.exclusive(async (_current, save) => { await save({ id: "workers" }); });
  assert.deepEqual(await scanner.read(), { id: "scanner" });
  assert.deepEqual(await workers.read(), { id: "workers" });
  objects.set("/account/configuration/workers.json", Buffer.from('{"id":42}'));
  await assert.rejects(workers.read());
});
