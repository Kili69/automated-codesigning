import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import { digest } from "../../src/cloud/releases.js";

export async function signingCertificateFixture() {
  const directory = await mkdtemp(join(tmpdir(), "detached-signing-test-"));
  const executable = process.env.OPENSSL_PATH || (process.platform === "win32" && existsSync("C:\\Program Files\\Git\\usr\\bin\\openssl.exe")
    ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
  process.env.OPENSSL_PATH = executable;
  const key = join(directory, "synthetic-key.pem");
  const cert = join(directory, "synthetic-cert.pem");
  try {
    execFileSync(executable, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Synthetic",
      "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=codeSigning",
      "-addext", "keyUsage=digitalSignature", "-keyout", key, "-out", cert], { stdio: "pipe" });
    const certificate = new X509Certificate(await readFile(cert));
    const origin = "https://kv-test.vault.azure.net";
    const version = "a".repeat(32);
    return { directory, privateKey: await readFile(key), certificate: {
      name: "Synthetic", certificateId: `${origin}/certificates/cs-test/${version}`,
      keyId: `${origin}/keys/cs-test/${version}`, der: certificate.raw.toString("base64"),
      thumbprint: digest(certificate.raw).toUpperCase(), expiresAt: new Date(certificate.validTo).toISOString(),
    }, cleanup: () => rm(directory, { recursive: true, force: true }) };
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}
