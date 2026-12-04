import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { BlobServiceClient } from "@azure/storage-blob";
import { BlobAccessPolicy, AdminConflictError, PolicyUnavailableError, EntraGroupDirectory, type PolicySnapshot } from "../src/cloud/access-policy.js";
import { GraphGroupAuthorizer } from "../src/cloud/membership.js";
import { ApplicationAuthorizer } from "../src/cloud/administration.js";
import { AuthorizationError } from "../src/cloud/auth.js";
import { accessGroupsSchema } from "../src/admin-models.js";
import { vaultCertificateName } from "../src/cloud/certificate-names.js";
import { AdministrationUnavailableError } from "../src/cloud/admin-errors.js";
import { automaticSigningModes } from "../src/risk-levels.js";

const user = "11111111-1111-4111-8111-111111111111";
const first = "22222222-2222-4222-8222-222222222222";
const second = "33333333-3333-4333-8333-333333333333";
const third = "44444444-4444-4444-8444-444444444444";
const credential = { async getToken() { return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 }; } };

test("group names are escaped prefix searches and duplicate names retain their object IDs", async () => {
  let calls = 0;
  const directory = new EntraGroupDirectory(credential, async input => {
    calls++;
    const url = new URL(input.toString());
    assert.equal(url.origin, "https://graph.microsoft.com");
    assert.equal(url.pathname, "/v1.0/groups");
    assert.equal(url.searchParams.get("$filter"), "securityEnabled eq true and startswith(displayName,'O''Neil')");
    assert.equal(url.searchParams.get("$top"), "21");
    return Response.json({ value: [
      { id: first, displayName: "O'Neil", securityEnabled: true, visibility: null },
      { id: second, displayName: "O'Neil", securityEnabled: true, visibility: "Private" },
      { id: third, displayName: "Hidden", securityEnabled: true, visibility: "HiddenMembership" },
      { id: user, displayName: "Not security", securityEnabled: false, visibility: null },
    ], "@odata.nextLink": "https://untrusted.invalid/never-follow" });
  });
  assert.deepEqual(await directory.search("  O'Neil  "), { groups: [
    { id: first, displayName: "O'Neil", available: true }, { id: second, displayName: "O'Neil", available: true },
  ], more: true });
  assert.equal(calls, 1, "nextLink is only an indication to refine the search");
  for (const query of ["a", "a\nb", "a".repeat(257)]) await assert.rejects(directory.search(query));
  assert.equal(calls, 1);
});

test("group search bounds results, resolves UUIDs directly and surfaces Graph failures", async () => {
  const many = new EntraGroupDirectory(credential, async () => Response.json({
    value: Array.from({ length: 21 }, (_, index) => ({
      id: `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
      displayName: "Engineering", securityEnabled: true, visibility: null,
    })),
  }));
  const result = await many.search("Engineering");
  assert.equal(result.groups.length, 20); assert.equal(result.more, true);
  const exact = new EntraGroupDirectory(credential, async input => {
    assert.equal(new URL(input.toString()).pathname, `/v1.0/groups/${first}`);
    return Response.json({ id: first, displayName: "Engineering", securityEnabled: true, visibility: null });
  });
  assert.deepEqual((await exact.search(first)).groups.map(group => group.id), [first]);
  assert.deepEqual(await new EntraGroupDirectory(credential, async () => new Response(null, { status: 404 })).search(first),
    { groups: [], more: false });
  await assert.rejects(new EntraGroupDirectory(credential, async () => new Response(null, { status: 403 })).search("Engineering"),
    AdministrationUnavailableError);
});

test("dynamic groups use OR, share membership queries and invalidate immediately on revision changes", async () => {
  let policy: PolicySnapshot = { revision: "initial", groups: { requestor: [first, second], approver: [third], auditor: [second] }, updatedAt: null };
  let calls = 0;
  const authorizer = new GraphGroupAuthorizer({ requestor: first, auditor: second, approver: third }, credential, async input => {
    calls++;
    const url = new URL(input.toString());
    assert.ok(url.pathname.includes("/transitiveMembers"));
    return Response.json({ value: url.pathname.includes(second) ? [{ id: user }] : [] });
  }, Date.now, { async read() { return policy; } });
  assert.deepEqual(await authorizer.getRoles(user), ["Submitter", "Audit.Reader"]);
  assert.equal(calls, 3);
  assert.deepEqual(await authorizer.getRoles(user), ["Submitter", "Audit.Reader"]);
  assert.equal(calls, 3);
  policy = { revision: "removed", groups: { requestor: [], approver: [third], auditor: [] }, updatedAt: null };
  await assert.rejects(authorizer.getRoles(user), AuthorizationError);
  assert.equal(calls, 4);
  policy = { ...policy, revision: "missing", warning: "Configuration missing" };
  assert.equal(await authorizer.isReady(), false);
  assert.throws(() => accessGroupsSchema.parse({ requestor: [first, first.toUpperCase()], approver: [], auditor: [] }));
});

test("approver role comes from the managed approver groups, not from the installer group", async () => {
  const authorizer = new GraphGroupAuthorizer({ requestor: first, auditor: second, approver: first }, credential, async input =>
    Response.json({ value: new URL(input.toString()).pathname.includes(third) ? [{ id: user }] : [] }), Date.now,
  { async read() { return { revision: "managed", groups: { requestor: [], approver: [third], auditor: [] }, updatedAt: null }; } });
  assert.deepEqual(await authorizer.getRoles(user), ["Approver"]);
  const locked = new GraphGroupAuthorizer({ requestor: first, auditor: second, approver: third }, credential,
    async () => Response.json({ value: [{ id: user }] }), Date.now,
    { async read() { return { revision: "locked", groups: { requestor: [first], approver: [], auditor: [] }, updatedAt: null }; } });
  assert.deepEqual(await locked.getRoles(user), ["Submitter"], "an empty approver list locks approvals");
});

test("only verified RG administrators retain admin-only recovery on a typed policy failure", async () => {
  const groups = { async getRoles(): Promise<never> { throw new PolicyUnavailableError("missing"); }, async isReady() { return false; } };
  const admin = { async getRoles(): Promise<["Administrator"]> { return ["Administrator"]; }, async isReady() { return true; } };
  assert.deepEqual(await new ApplicationAuthorizer(groups, admin).getRoles(user), ["Administrator"]);
  await assert.rejects(new ApplicationAuthorizer(groups, { ...admin, async getRoles() { return []; } }).getRoles(user), PolicyUnavailableError);
  const deleted = new GraphGroupAuthorizer({ requestor: first, auditor: second, approver: third }, credential,
    async () => new Response(null, { status: 404 }), Date.now,
    { async read() { return { revision: "saved", groups: { requestor: [first], approver: [], auditor: [] }, updatedAt: null }; } });
  assert.deepEqual(await new ApplicationAuthorizer(deleted, admin).getRoles(user), ["Administrator"]);
  assert.equal(await deleted.isReady(), false);
});

test("Blob configuration preserves revisions, detects conflicts and never resurrects bootstrap groups", async t => {
  const objects = new Map<string, { bytes: Buffer; etag: string }>();
  const leases = new Map<string, string>();
  let denyCertificateLocks = false;
  let existingLockConflict = false;
  let markerErrorCode: string | undefined;
  let lockErrorCode: string | undefined;
  let leaseErrorCode: string | undefined;
  let revision = 0;
  const server = createServer(async (request, response) => {
    const path = new URL(request.url!, "http://localhost").pathname;
    const previous = objects.get(path);
    response.setHeader("x-ms-request-id", "synthetic");
    response.setHeader("x-ms-version", "2025-01-05");
    if (denyCertificateLocks && path.includes("/certificate-locks/")) {
      response.writeHead(403, { "content-type": "application/xml", "x-ms-error-code": "AuthorizationPermissionMismatch" });
      response.end("<Error><Code>AuthorizationPermissionMismatch</Code><Message>Synthetic denied request</Message></Error>");
      return;
    }
    if (request.method === "PUT") {
      if (new URL(request.url!, "http://localhost").searchParams.get("comp") === "lease") {
        const action = request.headers["x-ms-lease-action"];
        if (action === "acquire" && leaseErrorCode) {
          response.writeHead(409, { "content-type": "application/xml", "x-ms-error-code": leaseErrorCode });
          response.end(`<Error><Code>${leaseErrorCode}</Code><Message>Synthetic lease failure</Message></Error>`);
          return;
        }
        const held = leases.get(path);
        const leaseId = String(request.headers["x-ms-lease-id"] ?? request.headers["x-ms-proposed-lease-id"]);
        if ((action === "acquire" && held) || (action !== "acquire" && held !== leaseId)) {
          response.writeHead(409, { "content-type": "application/xml" });
          response.end("<Error><Code>LeaseAlreadyPresent</Code><Message>Busy</Message></Error>"); return;
        }
        if (action === "release") leases.delete(path); else leases.set(path, leaseId);
        response.writeHead(action === "acquire" ? 201 : 200, { "x-ms-lease-id": leaseId });
        response.end(); return;
      }
      if (path.includes("/certificate-locks/") && (lockErrorCode || (existingLockConflict && previous))) {
        const code = lockErrorCode ?? "BlobAlreadyExists";
        response.writeHead(409, { "content-type": "application/xml", "x-ms-error-code": code });
        response.end(`<Error><Code>${code}</Code><Message>Synthetic lock failure</Message></Error>`);
        return;
      }
      if (path.endsWith("/access-initialized") && previous && markerErrorCode) {
        response.writeHead(409, { "content-type": "application/xml", "x-ms-error-code": markerErrorCode });
        response.end(`<Error><Code>${markerErrorCode}</Code><Message>Synthetic marker conflict</Message></Error>`);
        return;
      }
      if ((request.headers["if-none-match"] === "*" && previous)
        || (request.headers["if-match"] && previous?.etag !== request.headers["if-match"])) {
        response.writeHead(412, { "x-ms-error-code": "ConditionNotMet" }); response.end(); return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      const etag = `"${++revision}"`;
      objects.set(path, { bytes: Buffer.concat(chunks), etag });
      response.writeHead(201, { etag }); response.end(); return;
    }
    if (!previous) {
      response.writeHead(404, { "x-ms-error-code": "BlobNotFound", "content-type": "application/xml" });
      response.end(request.method === "HEAD" ? undefined : "<Error><Code>BlobNotFound</Code><Message>Not found</Message></Error>");
      return;
    }
    response.writeHead(200, { etag: previous.etag, "content-length": previous.bytes.length, "content-type": "application/json" });
    response.end(request.method === "HEAD" ? undefined : previous.bytes);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections(); }));
  const client = new BlobServiceClient(`http://127.0.0.1:${(server.address() as AddressInfo).port}/account`,
    undefined, { retryOptions: { maxTries: 1 } });
  const repo = new BlobAccessPolicy("test", credential, { requestor: [first], approver: [third], auditor: [second] }, client);
  const actor = { tenantId: user, objectId: user, roles: ["Administrator"] as ["Administrator"] };
  assert.equal((await repo.read()).revision, "bootstrap");
  const saved = await repo.save("bootstrap", { requestor: [second], approver: [third], auditor: [], automaticSigningEnabled: false }, actor);
  assert.deepEqual(await repo.read(), saved);
  assert.equal((await repo.read()).groups.automaticSigningEnabled, false);
  let enabled = await repo.save(saved.revision, { ...saved.groups, automaticSigningEnabled: true }, actor);
  assert.equal((await repo.read()).groups.automaticSigningEnabled, true);
  await t.test("all slider modes survive current/history reads without modifying older policy bytes", async () => {
    const historical = new Map([...objects].filter(([path]) => path.includes("/access-history/"))
      .map(([path, value]) => [path, Buffer.from(value.bytes)]));
    for (const mode of automaticSigningModes) {
      enabled = await repo.save(enabled.revision, { ...enabled.groups, automaticSigningMode: mode,
        automaticSigningEnabled: mode !== "manual" }, actor);
      assert.deepEqual(await repo.read(), enabled);
      assert.equal((await repo.read()).groups.automaticSigningMode, mode);
    }
    for (const [path, bytes] of historical) assert.deepEqual(objects.get(path)?.bytes, bytes);
    const legacyGroups = { ...enabled.groups };
    delete legacyGroups.automaticSigningMode;
    enabled = await repo.save(enabled.revision, legacyGroups, actor);
  });
  await t.test("an existing initialization marker with HTTP 409 permits policy changes but unrelated conflicts do not", async () => {
    const marker = objects.get("/account/configuration/access-initialized");
    markerErrorCode = "BlobAlreadyExists";
    const disabled = await repo.save(enabled.revision, { ...enabled.groups, automaticSigningEnabled: false }, actor);
    assert.deepEqual(await repo.read(), disabled);
    assert.equal(disabled.groups.automaticSigningEnabled, false);
    assert.notEqual(disabled.revision, enabled.revision);
    enabled = await repo.save(disabled.revision, { ...disabled.groups, automaticSigningEnabled: true }, actor);
    assert.equal((await repo.read()).groups.automaticSigningEnabled, true);
    assert.deepEqual(objects.get("/account/configuration/access-initialized"), marker);
    const count = objects.size;
    markerErrorCode = "ContainerBeingDeleted";
    await assert.rejects(repo.save(enabled.revision, { ...enabled.groups, automaticSigningEnabled: false }, actor),
      (error: unknown) => error instanceof Error && "statusCode" in error && error.statusCode === 409
        && "code" in error && error.code === "ContainerBeingDeleted");
    assert.equal(objects.size, count);
    assert.deepEqual(await repo.read(), enabled);
    markerErrorCode = undefined;
  });
  await assert.rejects(repo.save("bootstrap", { requestor: [], approver: [], auditor: [] }, actor), AdminConflictError);
  const concurrent = await Promise.allSettled([
    repo.save(enabled.revision, { requestor: [first], approver: [third], auditor: [] }, actor),
    repo.save(enabled.revision, { requestor: [second], approver: [third], auditor: [] }, actor),
  ]);
  assert.equal(concurrent.filter(result => result.status === "fulfilled").length, 1);
  assert.ok(concurrent.some(result => result.status === "rejected" && result.reason instanceof AdminConflictError));
  const pointer = "/account/configuration/access-groups.json";
  const latest = objects.get(pointer)!;
  const history = `/account/configuration/access-history/${JSON.parse(latest.bytes.toString()).revision}.json`;
  objects.delete(history);
  await assert.rejects(repo.read(), PolicyUnavailableError, "missing history is not mistaken for a missing pointer");
  objects.set(history, { bytes: Buffer.from("tampered"), etag: '"bad"' });
  await assert.rejects(repo.read(), PolicyUnavailableError);
  objects.delete(pointer);
  const recovery = await repo.read();
  assert.equal(recovery.revision, "missing");
  assert.deepEqual(recovery.groups, { requestor: [], approver: [], auditor: [] });
  assert.ok(recovery.warning);
  await repo.save("missing", { requestor: [], approver: [first], auditor: [third] }, actor);
  assert.deepEqual((await repo.read()).groups, { requestor: [], approver: [first], auditor: [third] });
  const legacyRevision = "55555555-5555-4555-8555-555555555555";
  const legacy = Buffer.from(JSON.stringify({ revision: legacyRevision, groups: { requestor: [first], auditor: [] },
    updatedAt: new Date().toISOString(), actor: { tenantId: user, objectId: user } }));
  objects.set(pointer, { bytes: legacy, etag: '"legacy"' });
  objects.set(`/account/configuration/access-history/${legacyRevision}.json`, { bytes: legacy, etag: '"legacy-history"' });
  assert.deepEqual((await repo.read()).groups, { requestor: [first], approver: [third], auditor: [] },
    "revisions saved before approver management keep the installer approver group");
  let started!: () => void;
  let finish!: () => void;
  const startedPromise = new Promise<void>(resolve => { started = resolve; });
  const finishPromise = new Promise<void>(resolve => { finish = resolve; });
  const active = repo.withCertificateLock("cs-test", async verify => {
    await verify(); started(); await finishPromise;
  });
  await startedPromise;
  try { await assert.rejects(repo.withCertificateLock("cs-test", async () => {}), AdminConflictError); }
  finally { finish(); await active; }
  await repo.withCertificateLock("cs-test", async verify => { await verify(); });
  const name = "Entwicklung / \u00e4 & <Code Signing>";
  await repo.withCertificateLock(name, async verify => { await verify(); });
  assert.ok(objects.has(`/account/configuration/certificate-locks/${vaultCertificateName(name)}`));
  assert.equal([...objects.keys()].some(path => path.includes("Entwicklung")), false);
  await t.test("existing lock blobs with HTTP 409 remain reusable without bypassing an active lease", async () => {
    existingLockConflict = true;
    const path = "/account/configuration/certificate-locks/cs-test";
    const previous = objects.get(path);
    assert.equal(await repo.withCertificateLock("cs-test", async verify => {
      await verify();
      await assert.rejects(repo.withCertificateLock("cs-test", async () => {
        assert.fail("a competing operation must not run");
      }), AdminConflictError);
      return "completed";
    }), "completed");
    assert.equal(objects.get(path), previous, "existing lock blob must not be overwritten");
    assert.equal(leases.has(path), false, "lease must be released after completion");
    await assert.rejects(repo.withCertificateLock("cs-test", async () => { throw new Error("operation failed"); }), /operation failed/);
    assert.equal(leases.has(path), false, "lease must be released after failure");
    await repo.withCertificateLock("cs-test", async verify => { await verify(); });
    existingLockConflict = false;
  });
  await t.test("unrelated HTTP 409 errors do not allow a certificate operation or masquerade as an active lease", async () => {
    for (const stage of ["create", "acquire"]) {
      if (stage === "create") lockErrorCode = "BlobImmutableDueToPolicy";
      else leaseErrorCode = "BlobImmutableDueToPolicy";
      await assert.rejects(repo.withCertificateLock("cs-test", async () => {
        assert.fail("operation must not run after a storage failure");
      }), error => {
        assert.ok(error instanceof AdministrationUnavailableError);
        assert.match(error.message, /HTTP 409, Azure-Code BlobImmutableDueToPolicy/);
        assert.doesNotMatch(error.message, /Synthetic/);
        return true;
      });
      lockErrorCode = undefined;
      leaseErrorCode = undefined;
    }
  });
  denyCertificateLocks = true;
  let invoked = false;
  await assert.rejects(repo.withCertificateLock("Example", async () => { invoked = true; }), error => {
    assert.ok(error instanceof AdministrationUnavailableError);
    assert.match(error.message, /Zertifikatssperre.*HTTP 403, Azure-Code AuthorizationPermissionMismatch/);
    assert.doesNotMatch(error.message, /Synthetic denied request/);
    return true;
  });
  assert.equal(invoked, false);
});

test("directory resolves security groups without membership writes and rejects hidden, foreign and unavailable groups", async () => {
  const send = (body: object) => async (input: Parameters<typeof fetch>[0], options?: RequestInit) => {
    const url = new URL(input.toString());
    assert.equal(url.pathname, `/v1.0/groups/${first}`);
    assert.equal(options?.method, undefined);
    assert.equal(options?.redirect, "error");
    return Response.json(body);
  };
  const normal = { id: first, displayName: "Engineering", securityEnabled: true, visibility: null };
  assert.equal((await new EntraGroupDirectory(credential, send(normal)).get(first)).displayName, "Engineering");
  for (const body of [{ ...normal, securityEnabled: false }, { ...normal, visibility: "HiddenMembership" }, { ...normal, id: second }]) {
    await assert.rejects(new EntraGroupDirectory(credential, send(body)).get(first));
  }
  assert.equal((await new EntraGroupDirectory(credential, async () => new Response(null, { status: 404 })).get(first)).available, false);
  await assert.rejects(new EntraGroupDirectory(credential, async () => new Response(null, { status: 403 })).get(first));
});
