import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { test } from "node:test";
import { z } from "zod";
import { baselineScannerVersions, newerScannerVersion, scannerVersionSchema, type ScannerUpdateRequest } from "../src/scanner-models.js";
import { ScannerCatalog } from "../src/cloud/scanner-catalog.js";
import { scannerBuildContext } from "../src/cloud/scanner-image.js";
import { AzureScannerUpdates } from "../src/cloud/scanner-azure.js";
import { ScannerUpdates, ScannerUpdateUnconfirmedError, type ScannerBaseline, type ScannerOperation,
  scannerOperationSchema, type ScannerUpdateRepository, type ScannerUpdateBackend } from "../src/cloud/scanner-updates.js";
import type { AnalysisStore, Container } from "../src/cloud/store.js";
import type { CloudActor } from "../src/cloud/auth.js";

const actor: CloudActor = { tenantId: "11111111-1111-4111-8111-111111111111", objectId: "22222222-2222-4222-8222-222222222222", roles: ["Administrator"] };
const groupId = `/subscriptions/${actor.tenantId}/resourceGroups/test`;
const base: ScannerBaseline = {
  jobId: `${groupId}/providers/Microsoft.App/jobs/job-pssa-123456abcdef`,
  registryId: `${groupId}/providers/Microsoft.ContainerRegistry/registries/crcs123456abcdef`,
  image: `crcs123456abcdef.azurecr.io/pssa-worker@sha256:${"a".repeat(64)}`,
  versions: { ...baselineScannerVersions }, guard: "c".repeat(64),
};
const nextImage = base.image.replace("a".repeat(64), "b".repeat(64));
class Repository implements ScannerUpdateRepository {
  current: ScannerOperation | null = null;
  locked = false;
  failSave: ScannerOperation["phase"] | undefined;
  async read() { return structuredClone(this.current); }
  async exclusive<T>(operation: (current: ScannerOperation | null, save: (value: ScannerOperation) => Promise<void>) => Promise<T>) {
    if (this.locked) return undefined;
    this.locked = true;
    try { return await operation(await this.read(), async value => {
      if (value.phase === this.failSave) throw new Error("state write unavailable");
      this.current = structuredClone(value);
    }); } finally { this.locked = false; }
  }
}
class Store implements AnalysisStore {
  objects = new Map<string, Buffer>();
  failAudit = false;
  async put(container: Container, path: string, value: Buffer) { this.objects.set(`${container}/${path}`, Buffer.from(value)); }
  async putIfAbsent(container: Container, path: string, value: Buffer) {
    if (this.failAudit) throw new Error("audit unavailable");
    if (!this.objects.has(`${container}/${path}`)) await this.put(container, path, value);
  }
  async get(container: Container, path: string) { const result = this.objects.get(`${container}/${path}`); if (!result) throw new Error("missing"); return result; }
  async list() { return []; }
  async listPage() { return { paths: [], continuationToken: null }; }
  async isReady() { return true; }
  async tryLease() { return undefined; }
}
function fixture() {
  const repository = new Repository(), store = new Store();
  const calls: string[] = [];
  let verify: Awaited<ReturnType<ScannerUpdateBackend["verify"]>> = "succeeded";
  let buildError: Error | undefined, publishError: Error | undefined;
  const backend: ScannerUpdateBackend = {
    async read() { return { base: structuredClone(base), canUpdate: true, reason: null }; },
    async versions() { return { ...baselineScannerVersions }; },
    async build() { calls.push("build"); if (buildError) throw buildError; return "run1"; },
    async poll() { return { state: "succeeded", image: nextImage }; },
    async activate(_base, image) { calls.push(`activate:${image}`); },
    async verify() { return verify; },
    async publish() { calls.push("publish"); if (publishError) throw publishError; },
  };
  const catalog = new ScannerCatalog(async () => Response.json({ info: { version: "1.200.0" } }));
  const service = new ScannerUpdates(backend, catalog, repository, store);
  const input: ScannerUpdateRequest = { scanner: "Semgrep", currentVersion: base.versions.Semgrep, version: "1.200.0", expectedImage: base.image, confirmed: true };
  return { service, repository, store, backend, catalog, calls, input,
    setVerify(value: typeof verify) { verify = value; }, setBuildError(value: typeof buildError) { buildError = value; },
    setPublishError(value: typeof publishError) { publishError = value; } };
}
test("stable scanner versions compare numerically, not lexically, without prereleases or shell inputs", () => {
  assert.equal(newerScannerVersion("1.200.0", "1.99.0"), true);
  assert.equal(newerScannerVersion("1.25.0.1", "1.25.0"), true);
  assert.equal(newerScannerVersion("1.25.0.0", "1.25.0"), false);
  assert.equal(newerScannerVersion("8.9.0", "8.30.0"), false);
  for (const version of ["v1.2.3", "1.02.3", "1.2.3-rc1", "1.2.3;exit", "../1.2.3"]) assert.equal(scannerVersionSchema.safeParse(version).success, false);
});
test("official catalogs verify stable releases and exact Gitleaks checksum; reject redirects, prereleases and oversized responses", async () => {
  const seen: string[] = [];
  const catalog = new ScannerCatalog(async (input, options) => {
    const url = String(input); seen.push(url);
    assert.equal(new Headers(options?.headers).has("Authorization"), false);
    if (url.includes("checksums")) return new Response(`${"a".repeat(64)}  gitleaks_8.31.0_linux_x64.tar.gz\n`);
    if (url.includes("pypi")) return Response.json({ info: { version: "1.200.0" } });
    return Response.json({ tag_name: url.includes("gitleaks") ? "v8.31.0" : "1.26.0", draft: false, prerelease: false });
  });
  assert.equal((await catalog.latest("PSScriptAnalyzer")).version, "1.26.0");
  assert.equal((await catalog.latest("Semgrep")).version, "1.200.0");
  assert.equal((await catalog.latest("Gitleaks")).sha256, "a".repeat(64));
  await catalog.latest("Gitleaks");
  assert.equal(seen.length, 4, "checks reuse the bounded catalog cache");
  await assert.rejects(new ScannerCatalog(async () => Response.redirect("https://attacker.invalid/")).latest("PSScriptAnalyzer"), /erlaubte/);
  await assert.rejects(new ScannerCatalog(async () => Response.json({ tag_name: "v1.26.0", draft: false, prerelease: true })).latest("PSScriptAnalyzer"));
  await assert.rejects(new ScannerCatalog(async () => new Response("x".repeat(1_000_001))).latest("PSScriptAnalyzer"), /Antwortlimit/);
  await assert.rejects(new ScannerCatalog(async input => String(input).includes("checksums")
    ? new Response(`${"a".repeat(64)}  wrong.tar.gz\n`) : Response.json({ tag_name: "v8.31.0", draft: false, prerelease: false })).latest("Gitleaks"), /Pruefsumme/);
});
function archiveFiles(archive: Buffer) {
  const bytes = gunzipSync(archive), files = new Map<string, string>();
  for (let offset = 0; bytes[offset];) {
    const header = bytes.subarray(offset, offset + 512);
    const name = header.subarray(0, 100).toString().replace(/\0.*$/, "");
    const length = Number.parseInt(header.subarray(124, 136).toString().replace(/\0.*$/, ""), 8);
    const checksum = Number.parseInt(header.subarray(148, 156).toString(), 8);
    const check = Buffer.from(header); check.fill(32, 148, 156);
    assert.equal(check.reduce((a, b) => a + b, 0), checksum);
    files.set(name, bytes.subarray(offset + 512, offset + 512 + length).toString());
    offset += 512 + Math.ceil(length / 512) * 512;
  }
  return files;
}
test("scanner build archives contain only fixed inputs, immutable base, side-by-side installation and an unprivileged smoke test", () => {
  for (const scanner of ["PSScriptAnalyzer", "Semgrep", "Gitleaks"] as const) {
    const files = archiveFiles(scannerBuildContext(base.image, scanner, { scanner, version: "9.0.0", checkedAt: new Date().toISOString(), sha256: "d".repeat(64) }, base.versions));
    assert.deepEqual([...files.keys()].sort(), scanner === "Gitleaks" ? ["Dockerfile", "gitleaks.json", "versions.json"] : ["Dockerfile", "versions.json"]);
    assert.deepEqual(JSON.parse(files.get("versions.json")!), { ...base.versions, [scanner]: "9.0.0" });
    assert.ok(files.get("Dockerfile")!.startsWith(`FROM ${base.image}\n`));
    assert.match(files.get("Dockerfile")!, /USER 10001:10001\nRUN node dist\/src\/analysis\/scanner-health.js/);
    if (scanner !== "PSScriptAnalyzer") assert.match(files.get("Dockerfile")!, /\/opt\/scanners\/(?:gitleaks|semgrep)\/9.0.0/);
  }
  assert.throws(() => scannerBuildContext("attacker.invalid/image:latest", "Semgrep", { scanner: "Semgrep", version: "9.0.0", checkedAt: new Date().toISOString() }, base.versions));
});
test("scanner rollout persists each checkpoint, survives service restart and publishes versions only after execution verification", async () => {
  const value = fixture();
  const queued = await value.service.start(value.input, actor);
  assert.equal(scannerOperationSchema.safeParse({ ...value.repository.current, to: "1.201.0" }).success, false);
  assert.equal(scannerOperationSchema.safeParse({ ...value.repository.current, release: {
    ...value.repository.current!.release, scanner: "PSScriptAnalyzer",
  } }).success, false);
  assert.equal(queued.operation?.phase, "queued");
  assert.equal("base" in queued.operation!, false, "private operation details are not exposed");
  await assert.rejects(value.service.start(value.input, actor), /bereits/);
  await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "building");
  const restarted = new ScannerUpdates(value.backend, value.catalog, value.repository, value.store);
  await restarted.reconcile();
  assert.equal(value.repository.current?.phase, "activating");
  assert.equal(value.calls.includes("publish"), false);
  value.setVerify("pending"); await restarted.reconcile();
  assert.equal(value.calls.includes("publish"), false);
  value.setVerify("succeeded"); await restarted.reconcile();
  assert.equal(value.repository.current?.phase, "completed");
  assert.deepEqual(value.calls, ["build", `activate:${nextImage}`, "publish"]);
  const stages = [...value.store.objects.values()].map(bytes => JSON.parse(bytes.toString()).stage);
  assert.deepEqual(stages, ["queued", "starting", "building", "activating", "verified", "completed"]);
});
test("stale targets, missing audit and distributed contention cannot start a paid build", async () => {
  const value = fixture();
  await assert.rejects(value.service.start({ ...value.input, expectedImage: nextImage }, actor), /inzwischen/);
  await assert.rejects(value.service.start({ ...value.input, version: "1.199.0" }, actor), /Neueste/);
  value.store.failAudit = true;
  await assert.rejects(value.service.start(value.input, actor), /audit/);
  value.store.failAudit = false; value.repository.locked = true;
  await assert.rejects(value.service.start(value.input, actor), /gesperrt/);
  assert.deepEqual(value.calls, []);
});
test("unconfirmed accepted builds and crash checkpoints are never blindly replayed", async () => {
  const value = fixture();
  value.setBuildError(new ScannerUpdateUnconfirmedError("accepted but response lost"));
  await value.service.start(value.input, actor); await value.service.reconcile(); await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "unconfirmed");
  assert.deepEqual(value.calls, ["build"]);
  await assert.rejects(value.service.start(value.input, actor), /geklaert/);
  await value.service.resolve(value.repository.current!.id);
  assert.equal(value.repository.current?.phase, "failed");
  const crash = fixture();
  await crash.service.start(crash.input, actor);
  crash.repository.current!.phase = "starting";
  await crash.service.reconcile();
  assert.equal(crash.repository.current?.phase, "unconfirmed");
  assert.deepEqual(crash.calls, []);
  const storage = fixture();
  await storage.service.start(storage.input, actor);
  storage.repository.failSave = "building";
  await storage.service.reconcile();
  assert.equal(storage.repository.current?.phase, "unconfirmed");
  storage.repository.failSave = undefined;
  await storage.service.reconcile(); await storage.service.reconcile(); await storage.service.reconcile();
  assert.equal(storage.repository.current?.phase, "completed");
  assert.equal(storage.calls.filter(call => call === "build").length, 1);
});
test("failed activation rolls back; a verified rollout with uncertain metadata is resumed without repeating activation", async () => {
  const value = fixture();
  await value.service.start(value.input, actor); await value.service.reconcile(); await value.service.reconcile();
  value.setVerify("failed"); await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "rollingBack");
  value.setVerify("succeeded"); await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "failed");
  assert.deepEqual(value.calls, ["build", `activate:${nextImage}`, `activate:${base.image}`]);
  const metadata = fixture();
  await metadata.service.start(metadata.input, actor); await metadata.service.reconcile(); await metadata.service.reconcile();
  metadata.setPublishError(new Error("response lost")); await metadata.service.reconcile();
  assert.equal(metadata.repository.current?.phase, "unconfirmed");
  assert.ok(metadata.repository.current?.verifiedAt);
  metadata.setPublishError(undefined); metadata.setVerify("failed");
  await metadata.service.reconcile();
  assert.equal(metadata.repository.current?.phase, "completed");
  assert.equal(metadata.calls.filter(call => call.startsWith("activate:")).length, 1);
});
test("event verification persists its request before starting, never replays an uncertain start and separately verifies rollback", async () => {
  const value = fixture();
  let starts = 0;
  value.backend.startVerification = async (_base, _image, beforeStart) => {
    await beforeStart(); starts++;
    assert.equal(value.repository.current?.verificationRequested, true);
    throw new ScannerUpdateUnconfirmedError("Execution accepted but response lost.");
  };
  await value.service.start(value.input, actor); await value.service.reconcile(); await value.service.reconcile();
  value.setVerify("pending");
  await value.service.reconcile(); await value.service.reconcile(); await value.service.reconcile();
  assert.equal(starts, 1); assert.equal(value.repository.current?.phase, "unconfirmed");
  value.setVerify("failed"); await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "rollingBack");
  value.backend.startVerification = async (target, image, beforeStart) => {
    assert.equal(target.image, nextImage); assert.equal(image, base.image);
    await beforeStart(); starts++;
    assert.equal(value.repository.current?.rollbackVerificationRequested, true);
  };
  value.setVerify("pending");
  await value.service.reconcile(); await value.service.reconcile();
  assert.equal(starts, 2);
  value.setVerify("succeeded"); await value.service.reconcile();
  assert.equal(value.repository.current?.phase, "failed");
});
function azureFixture() {
  const owner = "codesigning-123456abcdef";
  const job = { id: base.jobId, tags: { CodeSigningOwner: owner, Other: "keep", CodeSigningScannerProtocol: "1",
    CodeSigningScannerImage: base.image, CodeSigningScannerVersions: JSON.stringify(base.versions) },
  identity: { type: "UserAssigned", userAssignedIdentities: { synthetic: { clientId: actor.objectId } } },
  properties: { provisioningState: "Succeeded", environmentId: `${groupId}/environments/keep`, configuration: { replicaTimeout: 3600, triggerType: "Schedule" },
    template: { containers: [{ name: "psscriptanalyzer", image: base.image, resources: { cpu: 1, memory: "2Gi" }, env: [{ name: "UNCHANGED", value: "synthetic" }] }] } } };
  const signer = structuredClone(job);
  signer.id = base.jobId.replace("job-pssa-", "job-signing-");
  signer.properties.template.containers[0]!.image = base.image.replace("/pssa-worker@", "/signer@");
  signer.tags.CodeSigningScannerImage = signer.properties.template.containers[0]!.image;
  let permissions = true, success = false, startAllowed = true;
  const patches: unknown[] = [];
  const starts: unknown[] = [];
  let archive: Buffer | undefined;
  const transport: typeof fetch = async (input, options) => {
    const url = new URL(String(input)), path = url.pathname;
    if (url.hostname.endsWith(".blob.core.windows.net")) {
      assert.equal(new Headers(options?.headers).has("Authorization"), false);
      assert.ok(options?.body instanceof Uint8Array); archive = Buffer.from(options.body);
      return new Response(null, { status: 201 });
    }
    assert.equal(url.origin, "https://management.azure.com");
    assert.equal(new Headers(options?.headers).get("Authorization"), "Bearer synthetic-token");
    if (path === groupId) return Response.json({ tags: { CodeSigningOwner: owner } });
    if (path === base.jobId) {
      if (options?.method === "PATCH") {
        const patch = JSON.parse(String(options.body)); patches.push(patch);
        if (patch.properties?.template) job.properties.template = patch.properties.template;
        if (patch.tags) job.tags = patch.tags;
      }
      return Response.json(job);
    }
    if (path === signer.id) return Response.json(signer);
    if (path === base.registryId) return Response.json({ id: base.registryId, tags: { CodeSigningOwner: owner },
      properties: { loginServer: "crcs123456abcdef.azurecr.io" } });
    if (path.endsWith("/permissions")) return Response.json({ value: [{
      actions: permissions ? ["*"] : ["*/read"], notActions: startAllowed ? [] : ["Microsoft.App/jobs/start/action"],
    }] });
    if (path === `${base.jobId}/start`) {
      assert.equal(options?.method, "POST");
      starts.push(JSON.parse(String(options.body)));
      return Response.json({ name: "health-run" }, { status: 202 });
    }
    if (path.endsWith("/listBuildSourceUploadUrl")) return Response.json({ relativePath: "tasks-source/test/context.tar.gz",
      uploadUrl: "https://syntheticstorage.blob.core.windows.net/build/tasks-source/test/context.tar.gz?sig=synthetic" });
    if (path.endsWith("/scheduleRun")) {
      const request = JSON.parse(String(options?.body));
      assert.deepEqual(request.credentials, { sourceRegistry: { loginMode: "Default" } });
      assert.match(request.imageNames[0], /^pssa-worker:scanner-[a-f0-9-]{36}$/);
      assert.equal(request.sourceLocation, "tasks-source/test/context.tar.gz");
      return Response.json({ name: "run1" }, { status: 202 });
    }
    if (path.endsWith("/executions")) return Response.json({ value: success ? [{ properties: { status: "Succeeded",
      startTime: new Date().toISOString(), template: job.properties.template } }] : [] });
    throw new Error(`Unexpected Azure path: ${path}`);
  };
  const backend = new AzureScannerUpdates({ subscriptionId: actor.tenantId, resourceGroupName: "test" },
    { async getToken() { return { token: "synthetic-token", expiresOnTimestamp: Date.now() + 60000 }; } }, transport);
  return { backend, job, signer, patches, starts, archive: () => archive,
    setStartAllowed(value: boolean) { startAllowed = value; },
    setPermissions(value: boolean) { permissions = value; }, succeed() { success = true; } };
}
test("Azure rollout gates foundation and permissions, waits for a successful execution and preserves unrelated configuration", async () => {
  const value = azureFixture();
  const original = structuredClone(value.job);
  value.setPermissions(false);
  assert.equal((await value.backend.read()).canUpdate, false);
  assert.deepEqual(await value.backend.versions(), base.versions);
  value.setPermissions(true);
  const snapshot = await value.backend.read();
  assert.ok(snapshot.base); assert.equal(snapshot.canUpdate, true);
  const id = randomUUID();
  assert.equal(await value.backend.build(snapshot.base, { scanner: "Semgrep", version: "1.200.0", checkedAt: new Date().toISOString() }, id), "run1");
  assert.ok(value.archive());
  const versions = { ...base.versions, Semgrep: "1.200.0" };
  await value.backend.activate(snapshot.base, nextImage, versions);
  assert.deepEqual(value.job.tags, original.tags, "versions are not published before worker verification");
  await assert.rejects(value.backend.versions(), /Rollout/);
  const since = new Date(Date.now() - 1000).toISOString();
  assert.equal(await value.backend.verify(snapshot.base, nextImage, versions, since), "pending");
  value.succeed();
  assert.equal(await value.backend.verify(snapshot.base, nextImage, versions, since), "succeeded");
  await value.backend.publish(snapshot.base, nextImage, versions);
  assert.deepEqual(await value.backend.versions(), versions);
  assert.equal(value.job.tags.Other, "keep");
  assert.deepEqual(value.job.identity, original.identity);
  assert.deepEqual(value.job.properties.configuration, original.properties.configuration);
  assert.deepEqual(value.job.properties.template, { ...original.properties.template,
    containers: [{ ...original.properties.template.containers[0]!, image: nextImage }] });
  const patch = z.object({ properties: z.unknown() }).strict().safeParse(value.patches[0]);
  assert.equal(patch.success, true);
  value.job.tags.Other = "operator-change";
  assert.equal(await value.backend.verify(snapshot.base, nextImage, versions), "conflict");
  await assert.rejects(value.backend.activate(snapshot.base, nextImage, versions), /parallel/);
});

test("Event/minimum-zero scanner updates require Analysis-only start permission and use the exact default image/template for health", async () => {
  const value = azureFixture();
  value.setStartAllowed(false);
  assert.equal((await value.backend.read()).canUpdate, true, "scheduled workers do not need a new start permission");
  value.job.properties.configuration.triggerType = "Event";
  assert.equal((await value.backend.read()).canUpdate, false);
  value.setStartAllowed(true);
  const { base: snapshot } = await value.backend.read();
  assert.ok(snapshot);
  let checkpoints = 0;
  await value.backend.startVerification(snapshot, nextImage, async () => { checkpoints++; });
  assert.equal(checkpoints, 0, "an old image cannot be health-checked as the new image");
  await value.backend.activate(snapshot, nextImage, { ...base.versions, Semgrep: "1.200.0" });
  value.job.properties.provisioningState = "Updating";
  await value.backend.startVerification(snapshot, nextImage, async () => { checkpoints++; });
  assert.equal(checkpoints, 0);
  value.job.properties.provisioningState = "Succeeded";
  await value.backend.startVerification(snapshot, nextImage, async () => { checkpoints++; });
  assert.equal(checkpoints, 1); assert.deepEqual(value.starts, [{}], "no identity, command or secret overrides");
  assert.equal(await value.backend.verify(snapshot, nextImage, { ...base.versions, Semgrep: "1.200.0" }, new Date().toISOString()), "pending");
  value.succeed();
  assert.equal(await value.backend.verify(snapshot, nextImage, { ...base.versions, Semgrep: "1.200.0" }, new Date().toISOString()), "succeeded");
});

test("legacy installations do not fabricate versions; incompatible readers or malformed proof block new version bindings", async () => {
  const value = azureFixture();
  Reflect.deleteProperty(value.job.tags, "CodeSigningScannerProtocol");
  assert.equal((await value.backend.read()).base, null);
  assert.equal(await value.backend.versions(), undefined);
  value.job.tags.CodeSigningScannerProtocol = "1";
  Reflect.deleteProperty(value.signer.tags, "CodeSigningScannerProtocol");
  assert.equal((await value.backend.read()).canUpdate, false);
  await assert.rejects(value.backend.versions(), /kompatibel/);
  value.signer.tags.CodeSigningScannerProtocol = "1";
  value.job.tags.CodeSigningScannerVersions = '{"Semgrep":"9.0.0"}';
  await assert.rejects(value.backend.versions(), /Versionsnachweis/);
});
