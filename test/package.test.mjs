import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { unzipSync } from "fflate";

test("installation package contains the built application, deployment assets and a complete manifest", () => {
  const folder = `.package-test-${randomUUID()}`;
  const target = join(process.cwd(), folder);
  const runtime = mkdtempSync(join(tmpdir(), "codesigning-runtime-"));
  try {
    const output = execFileSync(process.execPath, ["scripts/build-package.mjs", "--skip-build", "--out", folder], { encoding: "utf8" });
    assert.match(output, /Installation package \d+\.\d+\.\d{10,}(?:-[A-Za-z0-9][A-Za-z0-9.-]*)? created/);
    const manifest = JSON.parse(readFileSync(join(target, "package-manifest.json"), "utf8"));
    assert.equal(manifest.format, "codesigning-installation-package-v2");
    assert.equal(manifest.version, /applicationVersion = "([^"]+)"/.exec(readFileSync("dist/src/version.js", "utf8"))?.[1]);
    for (const path of ["scripts/install-codesigning.ps1", "scripts/Setup-Email.ps1", "scripts/Codesigning-Branding.ps1", "scripts/Update-Azure.ps1", "scripts/Azure-Network.ps1", "scripts/Installation-Package.ps1", "scripts/Azure-ResourceNames.ps1",
      "infra/subscription.bicep", "infra/signing.bicep", "infra/resource-names.bicep", "infra/scanner-updates.bicep", "scripts/Scanner-Versions.ps1",
      "worker/scanners/versions.json", "worker/scanners/archive.mjs", "dist/src/analysis/scanner-health.js", "worker/Dockerfile", "worker/signing.Dockerfile", "worker/signing/sign.ps1",
      "dist/src/server.js", "dist/src/signing/main.js", "dist/src/i18n.js", "dist/public/pilot.js", "dist/public/language.js", "dist/public/yeti-logo.png", "dist/test/verify-authenticode.js",
      "test/authenticode.test.ps1", "package.json", "package-lock.json", ".dockerignore", "LICENSE", "NOTICE", "artifacts/web.zip"]) {
      assert.ok(path in manifest.files, `${path} is packaged`);
    }
    for (const name of ["LICENSE", "NOTICE"]) {
      assert.deepEqual(readFileSync(join(target, name)), readFileSync(name), `${name} is distributed unchanged`);
    }
    const names = Object.keys(manifest.files);
    assert.ok(!names.some(name => name.startsWith("src/") || name.endsWith(".ts") && !name.endsWith(".d.ts")), "no TypeScript sources");
    assert.ok(!names.some(name => /^dist\/test\//.test(name) && name !== "dist/test/verify-authenticode.js"), "no compiled tests except the signer validation asset");
    assert.ok(!names.some(name => name.startsWith("infra/") && !name.endsWith(".bicep")), "only Bicep templates");
    assert.ok(!names.some(name => name.startsWith("node_modules/") || name.startsWith(".git/")));
    for (const [name, hash] of Object.entries(manifest.files)) {
      assert.equal(createHash("sha256").update(readFileSync(join(target, name))).digest("hex"), hash, name);
    }
    const web = unzipSync(readFileSync(join(target, "artifacts/web.zip")));
    for (const name of ["dist/src/server.js", "dist/public/pilot.js", "public/checksum.js", "package.json", "LICENSE", "NOTICE", "node_modules/express/package.json"]) {
      assert.ok(name in web, `${name} is ready to deploy`);
    }
    assert.ok(!Object.keys(web).some(name => /^(src\/|test\/|dist\/test\/|\.env|\.git\/|worker\/|node_modules\/(?:typescript|esbuild|fflate)\/)/.test(name)),
      "web ZIP excludes source, tests, secrets, worker assets and build dependencies");
    for (const [name, data] of Object.entries(web)) {
      const path = join(runtime, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, data);
    }
    execFileSync(process.execPath, ["--input-type=module", "-e", `
      import assert from 'node:assert/strict';
      import { once } from 'node:events';
      import { readFileSync } from 'node:fs';
      import { createApp } from './dist/src/app.js';
      const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
      await Promise.all(Object.keys(pkg.dependencies).map(name => import(name)));
      const server = createApp().listen(0, '127.0.0.1');
      try {
        await once(server, 'listening');
        const response = await fetch('http://127.0.0.1:' + server.address().port + '/healthz');
        assert.equal(response.status, 200);
        assert.deepEqual(await response.json(), { status: 'ok' });
      } finally { await new Promise(resolve => server.close(resolve)); }
    `], { cwd: runtime, stdio: "pipe", timeout: 30000 });
    assert.throws(() => execFileSync(process.execPath, ["scripts/build-package.mjs", "--skip-build", "--out", "."], { stdio: "pipe" }),
      "the repository root is never used as package folder");
    assert.ok(existsSync("package.json"), "repository untouched");
  } finally {
    rmSync(target, { recursive: true, force: true });
    rmSync(runtime, { recursive: true, force: true });
  }
});
