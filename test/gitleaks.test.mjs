import assert from "node:assert/strict";
import { test } from "node:test";
import { GitleaksScanner } from "../dist/src/analysis/gitleaks.js";
import { GITLEAKS_VERSION } from "../dist/src/cloud/secret-scan.js";

test("real pinned Gitleaks detects synthetic secrets, ignores suppression and returns no secret values", async () => {
  const synthetic = "c9G4mX8pQ2rT6vN0aD5eF7hJ1kL3sU9wY4zB8nP2qR6tV0";
  const source = Buffer.from(`$api_key = '${synthetic}' # gitleaks:allow\r\nWrite-Output 'test'\r\n`);
  const config = process.env.GITLEAKS_CONFIG;
  process.env.GITLEAKS_CONFIG = "must-not-use-user-settings.toml";
  try {
    const result = await new GitleaksScanner().analyze(source, new AbortController().signal);
    assert.equal(result.engineVersion, GITLEAKS_VERSION);
    assert.ok(result.findings.some(item => item.ruleId === "generic-api-key" && item.startLine === 1));
    assert.ok(!JSON.stringify(result).includes(synthetic));
    assert.ok(result.findings.every(item => !("Secret" in item) && !("Match" in item) && !("Fingerprint" in item)));
    for (const filename of ["source.py", "Source.java", "source.js"]) {
      const report = await new GitleaksScanner().analyze(Buffer.from(`api_key = "${synthetic}"\n`), new AbortController().signal, filename);
      assert.ok(report.findings.some(item => item.ruleId === "generic-api-key"));
      assert.ok(!JSON.stringify(report).includes(synthetic));
    }
    const clean = await new GitleaksScanner().analyze(Buffer.from("param()\nWrite-Output 'hello'\n"), new AbortController().signal);
    assert.deepEqual(clean.findings, []);
    const cancelled = new AbortController();
    cancelled.abort();
    await assert.rejects(new GitleaksScanner().analyze(source, cancelled.signal), /fehlgeschlagen/);
  } finally {
    if (config === undefined) delete process.env.GITLEAKS_CONFIG;
    else process.env.GITLEAKS_CONFIG = config;
  }
});
