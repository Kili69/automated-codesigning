import { createHash } from "node:crypto";
import { certificateNameSchema, certificateReferenceSchema, vaultCertificateIdSchema } from "../admin-models.js";

const legacyName = /^cs-[a-z0-9][a-z0-9-]*$/;
export const certificateNameTag = "codesigning-name";

export function vaultCertificateName(value: string): string {
  const name = certificateReferenceSchema.parse(value);
  return legacyName.test(name) ? name : `cs-${createHash("sha256").update(name, "utf8").digest("hex")}`;
}

export function certificateDisplayName(id: string, tags?: Record<string, string>): string {
  vaultCertificateIdSchema.parse(id);
  const value = tags?.[certificateNameTag];
  if (value === undefined) return certificateReferenceSchema.parse(id);
  const name = certificateNameSchema.parse(value);
  if (vaultCertificateName(name) !== id) throw new Error("Zertifikatsname stimmt nicht mit der Vault-Kennung ueberein.");
  return name;
}
