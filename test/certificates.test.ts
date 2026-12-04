import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import { KeyVaultCertificates, openssl, publicCertificates, validateCodeSigning, validatePfx } from "../src/cloud/certificates.js";
import { certificateNameSchema, certificateReferenceSchema, certificateRequestSchema } from "../src/admin-models.js";
import { certificateDisplayName, certificateNameTag, vaultCertificateName } from "../src/cloud/certificate-names.js";
import { AdministrationUnavailableError } from "../src/cloud/admin-errors.js";
import { administrationPage } from "../src/cloud/admin-page.js";
import { PilotInputError } from "../src/cloud/service.js";
import { AdminConflictError } from "../src/cloud/access-policy.js";
import { AuthenticodeSigner } from "../src/signing/authenticode.js";
import { SigningCertificateError } from "../src/cloud/releases.js";
import { translateServiceMessage } from "../src/i18n.js";

const origin = "https://kv-test.vault.azure.net";
const credential = { async getToken(scope: string | string[]) {
  assert.equal(scope, "https://vault.azure.net/.default");
  return { token: "synthetic", expiresOnTimestamp: Date.now() + 60000 };
} };
const request = certificateRequestSchema.parse({
  name: "cs-test", commonName: "Code Signer", organization: "Example", country: "DE", keySize: 3072, validityMonths: 12,
});
const protectedPolicy = { key_props: { exportable: false, kty: "RSA" } };
const selectedOpenSSL = process.env.OPENSSL_PATH || (process.platform === "win32" && existsSync("C:\\Program Files\\Git\\usr\\bin\\openssl.exe")
  ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
process.env.OPENSSL_PATH = selectedOpenSSL;

test("certificate display names accept 1 to 64 characters without a prefix and keep legacy references", () => {
  for (const name of ["A", "A".repeat(64), "Code Signing / Entwicklung \u00e4 & <Test>", "UPPER_case.pfx", "../name"]) {
    assert.equal(certificateNameSchema.parse(name), name);
    const id = vaultCertificateName(name);
    assert.match(id, /^cs-[a-z0-9][a-z0-9-]*$/);
    assert.equal(certificateDisplayName(id, { [certificateNameTag]: name }), name);
  }
  for (const name of ["", " ", "A".repeat(65), "name\nother", "name\0other", "name\u0085other", "name\ud800other"]) {
    assert.equal(certificateNameSchema.safeParse(name).success, false);
  }
  assert.equal(certificateNameSchema.parse("  Example  "), "Example");
  assert.equal(vaultCertificateName("cs-test"), "cs-test");
  assert.notEqual(vaultCertificateName("Example"), vaultCertificateName("example"));
  const legacy = `cs-${"a".repeat(124)}`;
  assert.equal(certificateNameSchema.safeParse(legacy).success, false);
  assert.equal(certificateReferenceSchema.parse(legacy), legacy);
  assert.equal(vaultCertificateName(legacy), legacy);
  assert.equal(certificateDisplayName(legacy), legacy);
  assert.throws(() => certificateDisplayName(vaultCertificateName("One"), { [certificateNameTag]: "Two" }));
  assert.throws(() => certificateDisplayName("../unsafe"));
  for (const id of ["admin-pfx-name", "admin-csr-name"]) {
    assert.match(administrationPage, new RegExp(`id="${id}" maxlength="64" required`));
  }
  assert.doesNotMatch(administrationPage, /pattern="cs-/);
});

test("group administration lists saved groups per role and saves add/remove immediately", () => {
  for (const role of ["requestor", "auditor"]) {
    assert.match(administrationPage, new RegExp(`<label for="admin-${role}-list">[^<]+</label><select id="admin-${role}-list" size="5"></select>`));
    assert.match(administrationPage, new RegExp(`<button id="admin-${role}-remove" type="button" disabled>Ausgew\u00e4hlte Gruppe entfernen</button>`));
    assert.match(administrationPage, new RegExp(`id="admin-${role}-add"`));
  }
  assert.doesNotMatch(administrationPage, /admin-access-save|Gruppen speichern/);
  assert.match(administrationPage, /sofort gespeichert und auditiert/);
});

test("PFX import starts with file selection and keeps password and naming inside a cancellable dialog", () => {
  const [page, dialog] = administrationPage.split('<dialog id="admin-pfx-dialog"');
  assert.ok(page && dialog);
  assert.match(page, /id="admin-pfx-file" type="file"/);
  assert.doesNotMatch(page, /id="admin-pfx-(?:name|password|form)"|PFX sicher importieren/);
  assert.match(dialog, /id="admin-pfx-password-step"/);
  assert.match(dialog, /id="admin-pfx-name-step" hidden/);
  assert.match(dialog, /id="admin-pfx-cancel" type="button">Abbrechen/);
});

test("free certificate names survive CSR creation, pending listing, CSR retrieval and deletion", async () => {
  const name = "Entwicklung / \u00e4 <Code Signing>";
  const id = vaultCertificateName(name);
  let created = false;
  const calls: string[] = [];
  const manager = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    const path = new URL(input.toString()).pathname;
    calls.push(`${options?.method} ${path}`);
    if (path === "/certificates") return Response.json({ value: [{ id: `${origin}/certificates/${id}`, tags: { [certificateNameTag]: name } }] });
    if (options?.method === "POST") {
      assert.equal(path, `/certificates/${id}/create`);
      assert.equal(JSON.parse(String(options.body)).tags[certificateNameTag], name);
      created = true;
      return Response.json({ status: "inProgress" });
    }
    if (options?.method === "DELETE") return Response.json({});
    if (created && path.endsWith("/pending")) return Response.json({ status: "inProgress", csr: Buffer.from("synthetic-public-csr").toString("base64url") });
    if (created && path.endsWith("/policy")) return Response.json(protectedPolicy);
    return new Response(null, { status: 404 });
  });
  await manager.create({ ...request, name });
  assert.equal((await manager.list())[0]?.name, name);
  assert.match(await manager.csr(name), /BEGIN CERTIFICATE REQUEST/);
  await manager.remove(name);
  assert.ok(calls.includes(`GET /deletedcertificates/${id}`));
  assert.ok(calls.includes(`DELETE /certificates/${id}`));
});

test("Vault failures expose only controlled operation diagnostics, never provider bodies or credentials", async () => {
  for (const status of [403, 429, 500, 503]) {
    const manager = new KeyVaultCertificates(`${origin}/`, credential, async () =>
      new Response("sensitive-provider-body", { status }));
    await assert.rejects(manager.importPfx("Example", Buffer.from("not-sent"), "synthetic-password"), error => {
      assert.ok(error instanceof AdministrationUnavailableError);
      assert.match(error.message, new RegExp(`HTTP ${status}`));
      assert.doesNotMatch(error.message, /sensitive-provider-body|synthetic-password|not-sent/);
      return true;
    });
  }
});

test("CSR policy is non-exportable, unknown issuer, disabled and restricted to code signing", async () => {
  const calls: string[] = [];
  const manager = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    const url = new URL(input.toString());
    assert.equal(url.origin, origin);
    assert.equal(url.searchParams.get("api-version"), "7.4");
    assert.equal(options?.redirect, "error");
    calls.push(`${options?.method} ${url.pathname}`);
    if (options?.method !== "POST") return new Response(null, { status: 404 });
    const body = JSON.parse(String(options.body));
    assert.equal(body.attributes.enabled, false);
    assert.deepEqual(body.policy.key_props, { exportable: false, kty: "RSA", key_size: 3072, reuse_key: false });
    assert.deepEqual(body.policy.issuer, { name: "Unknown" });
    assert.deepEqual(body.policy.x509_props.ekus, ["1.3.6.1.5.5.7.3.3"]);
    assert.deepEqual(body.policy.x509_props.key_usage, ["digitalSignature"]);
    return Response.json({ status: "inProgress" });
  });
  let verified = 0;
  await manager.create(request, async () => { verified++; });
  assert.equal(verified, 1);
  assert.deepEqual(calls, ["GET /certificates/cs-test", "GET /certificates/cs-test/pending",
    "GET /deletedcertificates/cs-test", "POST /certificates/cs-test/create"]);
  await assert.rejects(manager.create(request, async () => { throw new Error("lease lost"); }), /lease lost/);
  assert.equal(calls.filter(call => call.startsWith("POST")).length, 1, "lost lease prevents a vault write");
  const occupied = new KeyVaultCertificates(`${origin}/`, credential, async () => Response.json({}));
  await assert.rejects(occupied.create(request), AdminConflictError);
});

test("pending key protection must be confirmed, and foreign pagination is rejected before sending credentials", async () => {
  for (const exportable of [false, true]) {
    const manager = new KeyVaultCertificates(`${origin}/`, credential, async input => {
      const path = new URL(input.toString()).pathname;
      if (path === "/certificates") return Response.json({ value: [{ id: `${origin}/certificates/cs-test` }] });
      if (path.endsWith("/pending")) return Response.json({ status: "inProgress" });
      if (path.endsWith("/policy")) return Response.json({ key_props: { exportable, kty: "RSA" } });
      return new Response(null, { status: 404 });
    });
    assert.equal((await manager.list())[0]?.state, exportable ? "UNSAFE" : "PENDING");
  }
  let calls = 0;
  const manager = new KeyVaultCertificates(`${origin}/`, credential, async () => {
    calls++;
    return Response.json({ value: [], nextLink: "https://foreign.invalid/certificates" });
  });
  await assert.rejects(manager.list());
  assert.equal(calls, 1);
  await assert.rejects(new KeyVaultCertificates(`${origin}/`, credential, async () =>
    Response.json({ value: [], nextLink: `${origin}/certificates?maxresults=25` })).list(), /zyklisch/);
});

test("signer chooses longest valid protected code-signing certificate across pages and rejects unsafe Vault links", async t => {
  const directory = await mkdtemp(join(tmpdir(), "codesigning-selection-test-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const key = join(directory, "synthetic.pem");
  const run = (args: string[]) => execFileSync(selectedOpenSSL, args, { stdio: ["pipe", "pipe", "pipe"] });
  run(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key]);
  const make = (days: number, usage = "digitalSignature") => new X509Certificate(run([
    "req", "-x509", "-key", key, "-days", String(days), "-subj", "/CN=Synthetic",
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=codeSigning",
    "-addext", `keyUsage=critical,${usage}`,
  ])).raw.toString("base64");
  const short = make(1), long = make(2), unsuitable = make(3, "keyEncipherment");
  const version = "a".repeat(32);
  const response = (name: string, der: string, enabled = true, exportable = false) => ({
    id: `${origin}/certificates/${name}/${version}`, kid: `${origin}/keys/${name}/${version}`,
    cer: der, attributes: { enabled }, policy: { key_props: { exportable, kty: "RSA" } },
  });
  const signer = new AuthenticodeSigner(`${origin}/`, credential, async input => {
    const url = new URL(input.toString());
    if (url.pathname === "/certificates") return Response.json(url.searchParams.has("page")
      ? { value: [{ id: `${origin}/certificates/cs-zz-long` }, { id: `${origin}/certificates/cs-long` }], nextLink: null }
      : { value: ["cs-short", "cs-disabled", "cs-exportable", "cs-wrong-usage"].map(name => ({ id: `${origin}/certificates/${name}` })),
        nextLink: `${origin}/certificates?page=2` });
    const name = url.pathname.split("/")[2]!;
    return Response.json(response(name, name === "cs-short" ? short : name === "cs-wrong-usage" ? unsuitable : long,
      name !== "cs-disabled", name === "cs-exportable"));
  });
  const selected = await signer.selectCertificate();
  assert.equal(selected.name, "cs-long"); assert.equal(selected.der, long);
  assert.equal((await signer.selectCertificate("cs-short")).der, short, "a group-linked certificate wins over the longest validity");
  await assert.rejects(signer.selectCertificate("cs-disabled"),
    error => error instanceof SigningCertificateError && /nicht verwendbar \(deaktiviert\)/.test(error.message));
  const gone = new AuthenticodeSigner(`${origin}/`, credential, async () => new Response(null, { status: 404 }));
  await assert.rejects(gone.selectCertificate("cs-gone"), error => error instanceof SigningCertificateError && /nicht mehr im Key Vault/.test(error.message));
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 3 * 86400000 });
  try {
    await assert.rejects(signer.selectCertificate("cs-short"),
      error => error instanceof SigningCertificateError && /abgelaufen\. Signierung abgebrochen; Zertifikat erneuern/.test(error.message));
  } finally { t.mock.timers.reset(); }
  for (const change of ["rotation", "disabled", "exportable", "key-type", "key-version", "certificate-bytes"]) {
    await t.test(`signing rechecks the unversioned protection policy and rejects ${change}`, async () => {
      const current = response("cs-long", change === "certificate-bytes" ? short : long);
      if (change === "rotation") current.id = current.id.replace(version, "b".repeat(32));
      if (change === "disabled") current.attributes.enabled = false;
      if (change === "exportable") current.policy.key_props.exportable = true;
      if (change === "key-type") current.policy.key_props.kty = "EC";
      if (change === "key-version") current.kid = current.kid.replace(version, "b".repeat(32));
      let reads = 0;
      const guarded = new AuthenticodeSigner(`${origin}/`, credential, async input => {
        assert.equal(new URL(input.toString()).pathname, "/certificates/cs-long");
        reads++;
        return Response.json(current);
      });
      await assert.rejects(guarded.sign(Buffer.from("# Synthetic; never executed.\n"), selected, AbortSignal.timeout(1000)),
        /Zertifikatsversion oder Schutzrichtlinie/);
      assert.equal(reads, 1);
    });
  }
  const unsafe = new AuthenticodeSigner(`${origin}/`, credential, async () =>
    Response.json({ value: [], nextLink: "https://unrelated.example/certificates" }));
  await assert.rejects(unsafe.selectCertificate(), /Folgepfad/);
  const loop = new AuthenticodeSigner(`${origin}/`, credential, async () =>
    Response.json({ value: [], nextLink: "/not-a-url" }));
  await assert.rejects(loop.selectCertificate());
  const empty = new AuthenticodeSigner(`${origin}/`, credential, async () => Response.json({ value: [] }));
  await assert.rejects(empty.selectCertificate(), /Kein aktives/);
});

test("real certificate/PFX validation and CSR key matching complete without exporting the private key", async t => {
  const directory = await mkdtemp(join(tmpdir(), "codesigning-cert-test-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const key = join(directory, "synthetic-key.pem");
  const cert = join(directory, "synthetic-cert.pem");
  const csr = join(directory, "synthetic-request.pem");
  const run = (args: string[], input?: string) => execFileSync(selectedOpenSSL, args,
    { ...(input === undefined ? {} : { input }), stdio: ["pipe", "pipe", "pipe"] });
  run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Synthetic",
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=codeSigning", "-keyout", key, "-out", cert]);
  run(["req", "-new", "-key", key, "-subj", "/CN=Synthetic", "-out", csr]);
  const pem = await readFile(cert);
  const leaf = publicCertificates(pem)[0]!;
  validateCodeSigning(leaf);
  assert.throws(() => validateCodeSigning(leaf, Date.parse(leaf.validTo) + 1), PilotInputError);
  assert.throws(() => publicCertificates(Buffer.from("-----BEGIN PRIVATE KEY-----")), PilotInputError);
  assert.throws(() => publicCertificates(Buffer.from("invalid")), PilotInputError);
  const password = "synthetic-pfx-password";
  const pfx = run(["pkcs12", "-export", "-in", cert, "-inkey", key, "-passout", "stdin"], `${password}\n`);
  const extracted = await openssl(["pkcs12", "-nokeys", "-passin", "fd:3"], pfx, password);
  assert.equal(extracted.includes(Buffer.from("PRIVATE KEY")), false);
  assert.deepEqual((await validatePfx(pfx, password)).raw, leaf.raw);
  await assert.rejects(validatePfx(pfx, "wrong-password"), error => {
    assert.ok(error instanceof PilotInputError);
    assert.equal(error.message, "Falsches Passwort");
    assert.equal(translateServiceMessage(error.message, "de"), "Falsches Passwort");
    assert.equal(translateServiceMessage(error.message, "en"), "Incorrect password");
    return true;
  });
  await assert.rejects(validatePfx(Buffer.from("not a PFX"), password), error => {
    assert.ok(error instanceof PilotInputError);
    assert.notEqual(error.message, "Falsches Passwort");
    return true;
  });
  await assert.rejects(validatePfx(Buffer.alloc(0), password), PilotInputError);
  await assert.rejects(openssl(["pkcs12", "-nokeys", "-passin", "fd:3"], pfx, "wrong-password"), PilotInputError);
  for (const value of ["", "synthetic-$(no-command)-'\"-\\-\u00e4"]) {
    const sample = run(["pkcs12", "-export", "-in", cert, "-inkey", key, "-passout", "stdin"], `${value}\n`);
    assert.ok((await openssl(["pkcs12", "-nokeys", "-passin", "fd:3"], sample, value)).includes(Buffer.from("BEGIN CERTIFICATE")));
  }
  assert.throws(() => validateCodeSigning(leaf, Date.parse(leaf.validFrom) - 1), PilotInputError);
  let enabled = false;
  let imports = 0;
  let merges = 0;
  const manager = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    const url = new URL(input.toString());
    const path = url.pathname;
    if (path === "/certificates/cs-test/pending" && options?.method === "GET") {
      if (!imports) return Response.json({ status: "inProgress", csr: run(["req", "-in", csr, "-outform", "DER"]).toString("base64url") });
      return new Response(null, { status: 404 });
    }
    if (options?.method === "POST") {
      const body = JSON.parse(String(options.body));
      assert.equal(body.attributes.enabled, false);
      if (path.endsWith("/import")) {
        imports++;
        assert.equal(body.policy.key_props.key_size, 2048);
        assert.equal(body.policy.key_props.exportable, false);
        assert.equal(body.pwd, password);
      } else if (path.endsWith("/pending/merge")) { merges++; }
      else assert.fail("Unexpected certificate mutation");
      return Response.json({});
    }
    if (options?.method === "PATCH") {
      assert.equal(path, "/certificates/cs-test/version1");
      enabled = true; return Response.json({});
    }
    if (path === "/certificates/cs-test" && (imports || merges)) return Response.json({
      id: `${origin}/certificates/cs-test/version1`, cer: leaf.raw.toString("base64url"), policy: protectedPolicy, attributes: { enabled },
    });
    return new Response(null, { status: 404 });
  });
  let verified = 0;
  assert.equal((await manager.merge("cs-test", pem, async () => { verified++; })).state, "READY");
  assert.equal(verified, 2, "lease verified before merge and before activation");
  assert.equal(merges, 1);
  const importer = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    if (options?.method === "GET" && !imports) return new Response(null, { status: 404 });
    return managerSend(input, options);
  });
  async function managerSend(input: Parameters<typeof fetch>[0], options?: RequestInit): Promise<Response> {
    const path = new URL(input.toString()).pathname;
    if (options?.method === "POST") {
      const body = JSON.parse(String(options.body)); imports++;
      assert.equal(body.policy.key_props.key_size, 2048); assert.equal(body.policy.key_props.exportable, false);
      return Response.json({});
    }
    if (options?.method === "PATCH") { assert.equal(path, "/certificates/cs-test/version1"); return Response.json({}); }
    return Response.json({ id: `${origin}/certificates/cs-test/version1`, cer: leaf.raw.toString("base64url"),
      policy: protectedPolicy, attributes: { enabled: true } });
  }
  assert.equal((await importer.importPfx("cs-test", pfx, password)).state, "READY");
  const displayName = "Code Signing / \u00e4 & <Example>";
  const internalName = vaultCertificateName(displayName);
  let freeNameImported = false;
  let freeNameEnabled = false;
  const namedImporter = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    const path = new URL(input.toString()).pathname;
    if (options?.method === "POST") {
      assert.equal(path, `/certificates/${internalName}/import`);
      const body = JSON.parse(String(options.body));
      assert.equal(body.tags[certificateNameTag], displayName);
      assert.equal(body.pwd, password);
      assert.equal(body.policy.key_props.exportable, false);
      freeNameImported = true;
      return Response.json({});
    }
    if (!freeNameImported) return new Response(null, { status: 404 });
    if (options?.method === "PATCH") {
      assert.equal(path, `/certificates/${internalName}/version1`);
      freeNameEnabled = true;
      return Response.json({});
    }
    if (path === "/certificates") return Response.json({ value: [{ id: `${origin}/certificates/${internalName}` }] });
    assert.equal(path, `/certificates/${internalName}`);
    return Response.json({ id: `${origin}/certificates/${internalName}/version1`, cer: leaf.raw.toString("base64url"),
      policy: protectedPolicy, attributes: { enabled: freeNameEnabled }, tags: { [certificateNameTag]: displayName } });
  });
  const imported = await namedImporter.importPfx(displayName, pfx, password);
  assert.equal(imported.name, displayName);
  assert.equal(imported.state, "READY");
  assert.equal((await namedImporter.list())[0]?.name, displayName);
  const wrongKey = join(directory, "different-key.pem");
  const wrongCert = join(directory, "different-cert.pem");
  run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Different",
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=codeSigning", "-keyout", wrongKey, "-out", wrongCert]);
  let writes = 0;
  const mismatch = new KeyVaultCertificates(`${origin}/`, credential, async (_input, options) => {
    if (options?.method !== "GET") writes++;
    return Response.json({ status: "inProgress", csr: run(["req", "-in", csr, "-outform", "DER"]).toString("base64url") });
  });
  await assert.rejects(mismatch.merge("cs-test", await readFile(wrongCert)), /gehoert nicht/);
  assert.equal(writes, 0);
  const missingEku = new X509Certificate(run(["req", "-x509", "-key", key, "-days", "2", "-subj", "/CN=WrongPurpose",
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth"]));
  assert.throws(() => validateCodeSigning(missingEku), PilotInputError);
  const ca = new X509Certificate(run(["req", "-x509", "-key", key, "-days", "2", "-subj", "/CN=SyntheticCA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "extendedKeyUsage=codeSigning"]));
  assert.throws(() => validateCodeSigning(ca), PilotInputError);
  let uploaded = false;
  let unsafeActivation = false;
  const unsafe = new KeyVaultCertificates(`${origin}/`, credential, async (_input, options) => {
    if (options?.method === "POST") { uploaded = true; return Response.json({}); }
    if (options?.method === "PATCH") unsafeActivation = true;
    return uploaded ? Response.json({ id: `${origin}/certificates/cs-test/version1`, cer: leaf.raw.toString("base64url"),
      policy: { key_props: { exportable: true, kty: "RSA" } } }) : new Response(null, { status: 404 });
  });
  await assert.rejects(unsafe.importPfx("cs-test", pfx, password), /bleibt deaktiviert/);
  assert.equal(unsafeActivation, false);
});

test("certificate deletion uses only ordinary soft-delete endpoint", async () => {
  const manager = new KeyVaultCertificates(`${origin}/`, credential, async (input, options) => {
    assert.equal(new URL(input.toString()).pathname, "/certificates/cs-test");
    assert.equal(options?.method, "DELETE");
    return Response.json({});
  });
  await manager.remove("cs-test");
  assert.throws(() => new KeyVaultCertificates("https://foreign.invalid/", credential));
  await assert.rejects(manager.remove("unsafe\0name"));
});
