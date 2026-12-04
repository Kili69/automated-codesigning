import type { CertificateBinding } from "../admin-models.js";
import type { AccessPolicyReader } from "./access-policy.js";
import type { CloudActor } from "./auth.js";
import type { CertificateExpiry } from "./certificates.js";
import { vaultCertificateName } from "./certificate-names.js";
import { PilotInputError, type CertificateBindingSource } from "./service.js";

/** Check-in or approval stops because the linked certificate is expired or the link is ambiguous. */
export class CertificateBindingError extends PilotInputError {}

export interface GroupMembership { isMember(groupId: string, objectId: string): Promise<boolean> }
export interface CertificateExpiryReader { expiry(name: string): Promise<CertificateExpiry | undefined> }

const date = (value: string) => new Date(value).toLocaleDateString("de-DE", { timeZone: "Europe/Berlin" });

export class CertificateBindingResolver implements CertificateBindingSource {
  constructor(
    private readonly policies: AccessPolicyReader,
    private readonly membership: GroupMembership,
    private readonly certificates: CertificateExpiryReader,
    private readonly now: () => number = Date.now,
  ) {}

  async resolve(actor: CloudActor): Promise<CertificateBinding | undefined> {
    const { groups } = await this.policies.read();
    const links = Object.entries(groups.certificates ?? {}).filter(([groupId]) => groups.requestor.includes(groupId));
    if (!links.length) return undefined;
    const matched: [string, string][] = [];
    for (const link of links) if (await this.membership.isMember(link[0], actor.objectId)) matched.push(link);
    if (new Set(matched.map(([, name]) => vaultCertificateName(name))).size > 1) {
      throw new CertificateBindingError(`Ihre Code-Signing-Requestor-Gruppen sind mit unterschiedlichen Zertifikaten verknuepft (${
        [...new Set(matched.map(([, name]) => name))].join(", ")}). Check-in abgebrochen; ein Administrator muss die Zuordnung eindeutig machen.`);
    }
    const [link] = matched;
    if (!link) return undefined;
    const [groupId, name] = link;
    const expiry = await this.assertNotExpired(name, "Check-in");
    return { groupId, certificateName: expiry?.name ?? name, certificateId: vaultCertificateName(name),
      ...(expiry ? { expiresAt: expiry.expiresAt } : {}) };
  }

  /** Only the expiry date is checked here; disabled or deleted certificates fail later in the signing service. */
  async assertNotExpired(name: string, stage: "Check-in" | "Approval"): Promise<CertificateExpiry | undefined> {
    const expiry = await this.certificates.expiry(name);
    if (expiry && Date.parse(expiry.expiresAt) <= this.now()) {
      throw new CertificateBindingError(`Das mit der Code-Signing-Requestor-Gruppe verknuepfte Zertifikat „${expiry.name}“ ist am ${
        date(expiry.expiresAt)} abgelaufen. ${stage} und Signierung abgebrochen. Ein Administrator muss das Zertifikat erneuern, ${
        stage === "Check-in" ? "bevor eine Datei eingereicht werden kann." : "danach muss die Datei neu eingereicht werden."}`);
    }
    return expiry;
  }
}
