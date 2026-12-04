import assert from "node:assert/strict";
import { test } from "node:test";
import { CertificateBindingError, CertificateBindingResolver } from "../src/cloud/certificate-binding.js";
import type { PolicySnapshot } from "../src/cloud/access-policy.js";
import type { CloudActor } from "../src/cloud/auth.js";
import { vaultCertificateName } from "../src/cloud/certificate-names.js";

const user = "11111111-1111-4111-8111-111111111111";
const teamA = "22222222-2222-4222-8222-222222222222";
const teamB = "33333333-3333-4333-8333-333333333333";
const plain = "44444444-4444-4444-8444-444444444444";
const actor: CloudActor = { tenantId: user, objectId: user, roles: ["Submitter"] };
const now = Date.parse("2026-11-10T12:00:00Z");

function resolver(certificates: Record<string, string>, memberOf: string[], expiries: Record<string, string> = {}) {
  const policy: PolicySnapshot = { revision: "r1", updatedAt: null,
    groups: { requestor: [teamA, teamB, plain], approver: [], auditor: [], certificates } };
  return new CertificateBindingResolver({ async read() { return policy; } },
    { async isMember(groupId) { return memberOf.includes(groupId); } },
    { async expiry(name) { return expiries[name] ? { name, expiresAt: expiries[name]! } : undefined; } }, () => now);
}

test("check-in binds the certificate of the requestor's linked group and falls back to the longest validity", async () => {
  assert.equal(await resolver({}, [teamA]).resolve(actor), undefined, "no links: longest validity");
  assert.equal(await resolver({ [teamA]: "Team A" }, [plain]).resolve(actor), undefined, "member only of unlinked groups");
  assert.deepEqual(await resolver({ [teamA]: "Team A" }, [teamA, plain], { "Team A": "2027-01-01T00:00:00.000Z" }).resolve(actor),
    { groupId: teamA, certificateName: "Team A", certificateId: vaultCertificateName("Team A"), expiresAt: "2027-01-01T00:00:00.000Z" });
  assert.equal((await resolver({ [teamA]: "Shared", [teamB]: "Shared" }, [teamA, teamB]).resolve(actor))?.certificateName, "Shared",
    "two groups with the same certificate are not ambiguous");
  assert.equal((await resolver({ [teamA]: "Team A" }, [teamA]).resolve(actor))?.expiresAt, undefined,
    "only the expiry date is checked; an unreadable certificate fails later in the signing service");
});

test("check-in stops for ambiguous links and expired linked certificates", async () => {
  await assert.rejects(resolver({ [teamA]: "Team A", [teamB]: "Team B" }, [teamA, teamB]).resolve(actor),
    error => error instanceof CertificateBindingError && /unterschiedlichen Zertifikaten verknuepft \(Team A, Team B\)/.test(error.message));
  await assert.rejects(resolver({ [teamA]: "Team A" }, [teamA], { "Team A": "2026-11-09T00:00:00.000Z" }).resolve(actor),
    error => error instanceof CertificateBindingError
      && /„Team A“ ist am 9\.11\.2026 abgelaufen\. Check-in und Signierung abgebrochen\..*bevor eine Datei eingereicht werden kann/.test(error.message));
  assert.equal(await resolver({}, []).assertNotExpired("Team A", "Approval"), undefined, "unknown expiry does not block approval");
  await assert.rejects(resolver({}, [], { "Team A": "2026-11-10T12:00:00.000Z" }).assertNotExpired("Team A", "Approval"),
    /Approval und Signierung abgebrochen\..*danach muss die Datei neu eingereicht werden/);
});
