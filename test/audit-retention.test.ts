import assert from "node:assert/strict";
import { test } from "node:test";
import { AzureAuditRetention } from "../src/cloud/audit-retention.js";
import { AdminConflictError } from "../src/cloud/access-policy.js";
import { AdministrationUnavailableError } from "../src/cloud/admin-errors.js";

const config = { subscriptionId: "11111111-1111-4111-8111-111111111111", resourceGroupName: "RG-Test", storageAccount: "stexample" };
const credential = { async getToken(scope: string | string[]) {
  assert.equal(scope, "https://management.azure.com/.default");
  return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 };
} };
const policy = (state: string, days = 30, etag = '"v1"') =>
  Response.json({ etag, properties: { state, immutabilityPeriodSinceCreationInDays: days } });
const noContainerPolicy = { properties: { deleted: false, hasImmutabilityPolicy: false } };

test("WORM absence is confirmed against the real container; errors never mean Disabled", async () => {
  const calls: string[] = [];
  const source = new AzureAuditRetention(config, credential, async (input, init) => {
    const url = new URL(input.toString()); calls.push(url.pathname);
    assert.equal(url.origin, "https://management.azure.com");
    assert.equal(url.searchParams.get("api-version"), "2025-06-01");
    assert.equal(init?.method, "GET"); assert.equal(init.redirect, "error");
    return url.pathname.endsWith("/default") ? new Response(null, { status: 404 }) : Response.json(noContainerPolicy);
  });
  assert.deepEqual(await source.read(), { state: "Disabled", days: null, etag: null });
  assert.ok(calls[0]?.endsWith("/containers/audit/immutabilityPolicies/default"));
  assert.ok(calls[1]?.endsWith("/containers/audit"));
  for (const status of [403, 404, 500]) {
    let count = 0;
    const failed = new AzureAuditRetention(config, credential, async () => {
      count++; return new Response(null, { status });
    });
    await assert.rejects(failed.read(), AdministrationUnavailableError);
    assert.equal(count, status === 404 ? 2 : 1);
  }
  await assert.rejects(new AzureAuditRetention(config, credential, async () => policy("Locked", 0)).read());
});

test("Azure's empty Deleted policy is inactive only when the existing container confirms no policy", async () => {
  for (const properties of [
    { deleted: false, hasImmutabilityPolicy: false },
    { deleted: false, hasImmutabilityPolicy: true },
    { deleted: true, hasImmutabilityPolicy: false },
    {},
  ]) {
    const requests: string[] = [];
    const source = new AzureAuditRetention(config, credential, async (input, init) => {
      assert.equal(init?.method, "GET");
      requests.push(new URL(input.toString()).pathname);
      return input.toString().includes("/immutabilityPolicies/") ? policy("Deleted", 0, "") : Response.json({ properties });
    });
    if ("hasImmutabilityPolicy" in properties && properties.hasImmutabilityPolicy === false && properties.deleted === false) {
      assert.deepEqual(await source.read(), { state: "Disabled", days: null, etag: null });
    } else await assert.rejects(source.read(), AdministrationUnavailableError);
    assert.equal(requests.length, 2);
  }
  for (const [days, etag] of [[30, ""], [0, '"unexpected"']] as const) {
    await assert.rejects(new AzureAuditRetention(config, credential, async () => policy("Deleted", days, etag)).read());
  }
});

test("activation creates only audit retention, locks with the reread ETag and persists across instances", async () => {
  let state: "Disabled" | "Unlocked" | "Locked" = "Disabled";
  const writes: string[] = [];
  const send: typeof fetch = async (input, init) => {
    const url = new URL(input.toString());
    assert.match(url.pathname, /\/containers\/audit(?:\/immutabilityPolicies\/default(?:\/lock)?)?$/);
    if (init?.method === "PUT") {
      writes.push("create");
      assert.deepEqual(JSON.parse(String(init.body)), { properties: {
        immutabilityPeriodSinceCreationInDays: 30, allowProtectedAppendWrites: false, allowProtectedAppendWritesAll: false,
      } });
      state = "Unlocked"; return policy(state);
    }
    if (init?.method === "POST") {
      assert.ok(url.pathname.endsWith("/lock"));
      assert.equal(new Headers(init.headers).get("If-Match"), '"v1"');
      writes.push("lock"); state = "Locked"; return policy(state, 30, '"v2"');
    }
    if (!url.pathname.endsWith("/default")) return Response.json(noContainerPolicy);
    return state === "Disabled" ? new Response(null, { status: 404 }) : policy(state, 30, state === "Locked" ? '"v2"' : '"v1"');
  };
  const source = new AzureAuditRetention(config, credential, send);
  const locked = { state: "Locked", days: 30, etag: '"v2"' };
  assert.deepEqual(await source.activate(30, null), locked);
  const restarted = new AzureAuditRetention(config, credential, send);
  assert.deepEqual(await restarted.read(), locked);
  assert.deepEqual(await restarted.activate(30, null), locked, "same locked duration is idempotent");
  await assert.rejects(restarted.activate(31, '"v2"'), AdminConflictError);
  assert.deepEqual(writes, ["create", "lock"]);
  const costUrl = new URL(source.costAnalysisUrl);
  assert.equal(costUrl.origin, "https://portal.azure.com");
  assert.ok(decodeURIComponent(costUrl.hash).includes(`/subscriptions/${config.subscriptionId}/resourceGroups/RG-Test`));
});

test("stale or different unlocked policies cannot be changed; invalid duration never sends a request", async () => {
  const methods: string[] = [];
  const source = new AzureAuditRetention(config, credential, async (_input, init) => {
    methods.push(init!.method!); return policy("Unlocked");
  });
  for (const days of [0, 146001, 1.5, NaN]) await assert.rejects(source.activate(days, null));
  assert.deepEqual(methods, []);
  await assert.rejects(source.activate(30, '"old"'), AdminConflictError);
  await assert.rejects(source.activate(31, '"v1"'), AdminConflictError);
  assert.deepEqual(methods, ["GET", "GET"]);
});

test("failed or unconfirmed Azure locking is explicit and never returns a locked success", async () => {
  for (const status of [409, 412, 503, 200]) {
    const methods: string[] = [];
    const source = new AzureAuditRetention(config, credential, async (_input, init) => {
      methods.push(init!.method!);
      return init?.method === "POST" ? new Response(null, { status }) : policy("Unlocked");
    });
    await assert.rejects(source.activate(30, '"v1"'),
      status === 409 || status === 412 ? AdminConflictError : AdministrationUnavailableError);
    assert.deepEqual(methods, status === 200 ? ["GET", "POST", "GET"] : ["GET", "POST"]);
    assert.equal((await source.read()).state, "Unlocked");
  }
});
