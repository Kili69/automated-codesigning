import { randomUUID } from "node:crypto";
import { artifactBytes, digest, type ScriptSigner } from "../cloud/releases.js";
import type { ObjectStore } from "../cloud/store.js";

export async function probeSigning(store: ObjectStore, signer: ScriptSigner, principalId: string) {
  if (!await store.isReady()) throw new Error("Signatur-Probe: Quell-/Nachweiscontainer nicht erreichbar.");
  await Promise.all([store.listPage("decisions", "", 1), store.listPage("signed", "", 1)]);
  const certificate = await signer.selectCertificate();
  const original = Buffer.from("# Synthetic deployment self-test; never executed.\nWrite-Output 'deployment-self-test'\n", "utf8");
  const signal = AbortSignal.timeout(240000);
  const signed = artifactBytes(await signer.sign(original, certificate, signal));
  await signer.verify(original, signed, certificate, signal);
  const id = randomUUID();
  const prefix = `deployment-probes/${id}`;
  const report = { kind: "signing-deployment-probe", id, completedAt: new Date().toISOString(), workerPrincipalId: principalId,
    certificateName: certificate.name, certificateThumbprint: certificate.thumbprint,
    selectedCertificateId: certificate.certificateId, selectedKeyId: certificate.keyId,
    originalSha256: digest(original), signedSha256: digest(signed), codeExecuted: false };
  const bytes = Buffer.from(JSON.stringify(report));
  for (const [container, path, value] of [
    ["signed", `${prefix}/script.ps1`, signed], ["decisions", `${prefix}.json`, bytes], ["audit", `${prefix}.json`, bytes],
  ] as const) {
    await store.put(container, path, value);
    if (!(await store.get(container, path)).equals(value)) throw new Error("Signatur-Probe: Storage-Ruecklesepruefung fehlgeschlagen.");
  }
  return { ...report, blobWriteReadVerified: true };
}
