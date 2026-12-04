import assert from "node:assert/strict";
import { test } from "node:test";
import { ApplicationAuthorizer, AzureRbacAuthorizer } from "../src/cloud/administration.js";
import { AuthenticationUnavailableError, AuthorizationError } from "../src/cloud/auth.js";
import { RoleCache } from "../src/cloud/role-cache.js";

const subscriptionId = "11111111-1111-4111-8111-111111111111";
const objectId = "33333333-3333-4333-8333-333333333333";
const resourceGroupName = "RD-CodeSigning";
const scope = `/subscriptions/${subscriptionId}/resourceGroups/${resourceGroupName}`;
const owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c";
const reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
const credential = {
  async getToken(resource: string | string[]) {
    assert.equal(resource, "https://management.azure.com/.default");
    return { token: "test-token", expiresOnTimestamp: Date.now() + 60000 };
  },
};
function assignment(role: string, selectedScope = scope, condition: string | null = null) {
  return { properties: {
    roleDefinitionId: `/subscriptions/${subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/${role}`,
    scope: selectedScope, condition,
  } };
}

test("ARM checks active RG and inherited roles, with transitive user filter, bounded cache and pagination", async () => {
  let time = 0;
  let calls = 0;
  let selected = contributor;
  const send: typeof fetch = async (input, options) => {
    calls++;
    const url = new URL(input.toString());
    assert.equal(url.origin, "https://management.azure.com");
    assert.equal(url.pathname, `${scope}/providers/Microsoft.Authorization/roleAssignments`);
    assert.equal(url.searchParams.get("$filter"), `atScope() and assignedTo('${objectId}')`);
    assert.equal(url.searchParams.get("api-version"), "2022-04-01");
    assert.equal(options?.redirect, "error");
    assert.equal(new Headers(options?.headers).get("Authorization"), "Bearer test-token");
    if (!url.searchParams.has("$skipToken")) {
      url.searchParams.set("$skipToken", "page-2");
      return Response.json({ value: [assignment(reader)], nextLink: url.href });
    }
    return Response.json({ value: [
      assignment(selected, `/subscriptions/${subscriptionId}`),
      assignment(selected, "/providers/Microsoft.Management/managementGroups/parent"),
    ] });
  };
  const authorizer = new AzureRbacAuthorizer({ subscriptionId, resourceGroupName }, credential, send, () => time);
  assert.deepEqual(await Promise.all([authorizer.getRoles(objectId), authorizer.getRoles(objectId)]),
    [["Administrator"], ["Administrator"]]);
  assert.equal(calls, 2, "concurrent callers share both pages");
  const roles = await authorizer.getRoles(objectId);
  roles.length = 0;
  assert.deepEqual(await authorizer.getRoles(objectId), ["Administrator"]);
  selected = reader;
  time = 30000;
  assert.deepEqual(await authorizer.getRoles(objectId), []);
  assert.deepEqual(await authorizer.getRoles(objectId), []);
  assert.equal(calls, 4, "negative result is cached");
  selected = owner;
  time = 60000;
  assert.deepEqual(await authorizer.getRoles(objectId), ["Administrator"]);
});

test("Reader, custom roles and conditional Owner assignments never confer website administration", async () => {
  for (const entry of [
    assignment(reader), assignment(objectId), assignment(owner, scope, "@Resource[condition]"),
  ]) {
    const authorizer = new AzureRbacAuthorizer({ subscriptionId, resourceGroupName }, credential,
      async () => Response.json({ value: [entry] }));
    assert.deepEqual(await authorizer.getRoles(objectId), []);
  }
});

test("ARM malformed, failed, foreign-scope, redirected and cyclic responses fail closed without caching errors", async () => {
  const endpoint = `https://management.azure.com${scope}/providers/Microsoft.Authorization/roleAssignments`;
  for (const response of [
    () => new Response("denied", { status: 403 }),
    () => Response.json({ value: [{ properties: {} }] }),
    () => Response.json({ value: [assignment(owner, `${scope}/providers/Microsoft.Web/sites/child`)] }),
    () => Response.json({ value: [assignment(owner, `/subscriptions/${objectId}`)] }),
    () => Response.json({ value: [assignment(owner)], nextLink: "https://attacker.invalid/roles" }),
    () => Response.json({ value: [assignment(owner)], nextLink: `${endpoint}?api-version=2022-04-01` }),
  ]) {
    let calls = 0;
    const authorizer = new AzureRbacAuthorizer({ subscriptionId, resourceGroupName }, credential, async () => { calls++; return response(); });
    await assert.rejects(authorizer.getRoles(objectId), AuthenticationUnavailableError);
    const first = calls;
    await assert.rejects(authorizer.getRoles(objectId), AuthenticationUnavailableError);
    assert.ok(calls > first, "failures must not be cached as grants or denials");
    assert.equal(await authorizer.isReady(), false);
  }
  const missingToken = new AzureRbacAuthorizer({ subscriptionId, resourceGroupName }, { async getToken() { return null; } });
  await assert.rejects(missingToken.getRoles(objectId), AuthenticationUnavailableError);
  await assert.rejects(missingToken.getRoles("bad-id"));
});

test("group and administration rights combine without promoting administrators to business roles", async () => {
  const groups = {
    async getRoles(): Promise<["Submitter"]> { return ["Submitter"]; },
    async isReady() { return true; },
  };
  const administrators = {
    async getRoles(): Promise<["Administrator"]> { return ["Administrator"]; },
    async isReady() { return true; },
  };
  const combined = new ApplicationAuthorizer(groups, administrators);
  assert.deepEqual(await combined.getRoles(objectId), ["Submitter", "Administrator"]);
  const noGroups = {
    async getRoles(): Promise<never> { throw new AuthorizationError("not a group member"); },
    async isReady() { return true; },
  };
  assert.deepEqual(await new ApplicationAuthorizer(noGroups, administrators).getRoles(objectId), ["Administrator"]);
  const noAdmin = { async getRoles() { return []; }, async isReady() { return true; } };
  await assert.rejects(new ApplicationAuthorizer(noGroups, noAdmin).getRoles(objectId), AuthorizationError);
  assert.deepEqual(await new ApplicationAuthorizer(groups, noAdmin).getRoles(objectId), ["Submitter"]);
  const failed = {
    async getRoles(): Promise<never> { throw new AuthenticationUnavailableError("offline"); },
    async isReady() { return false; },
  };
  await assert.rejects(new ApplicationAuthorizer(failed, administrators).getRoles(objectId), AuthenticationUnavailableError);
  await assert.rejects(new ApplicationAuthorizer(groups, failed).getRoles(objectId), AuthenticationUnavailableError);
  assert.equal(await new ApplicationAuthorizer(groups, failed).isReady(), false);
  assert.equal(await combined.isReady(), true);
});

test("shared role cache evicts old identities and retries expired and failed checks", async () => {
  const cache = new RoleCache();
  let loads = 0;
  const load = async (): Promise<["Submitter"]> => { loads++; return ["Submitter"]; };
  for (let i = 0; i < 1025; i++) await cache.get(String(i), load);
  await cache.get("0", load);
  assert.equal(loads, 1026, "oldest entry must be evicted at the limit");
});

test("ARM readiness uses a coalesced one-minute probe and checks permission without granting roles", async () => {
  let time = 0;
  let calls = 0;
  const authorizer = new AzureRbacAuthorizer({ subscriptionId, resourceGroupName }, credential, async input => {
    calls++;
    assert.equal(new URL(input.toString()).searchParams.get("$filter"), "atScope()");
    return Response.json({ value: [] });
  }, () => time);
  assert.deepEqual(await Promise.all([authorizer.isReady(), authorizer.isReady()]), [true, true]);
  assert.equal(calls, 1);
  time = 60000;
  assert.equal(await authorizer.isReady(), true);
  assert.equal(calls, 2);
});
