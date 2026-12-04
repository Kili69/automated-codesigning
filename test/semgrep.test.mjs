import assert from "node:assert/strict";
import { test } from "node:test";
import { SemgrepAnalyzer } from "../dist/src/analysis/semgrep.js";
import { scannerVersionSchema } from "../dist/src/scanner-models.js";

test("real Semgrep scans all three languages without executing source or accepting reported partial scans", async () => {
  const scanner = new SemgrepAnalyzer();
  for (const [filename, clean, unsafe, rule] of [
    ["hello.py", "print('hello')\n", "eval(user_input) # nosemgrep\n", "python-dynamic-code"],
    ["Hello.java", "class Hello {}\n", 'class Hello { void run(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); } }\n', "java-process"],
    ["hello.js", "console.log('hello');\n", "eval(userInput); // nosemgrep\n", "javascript-dynamic-code"],
  ]) {
    assert.equal((await scanner.analyze(Buffer.from(clean), AbortSignal.timeout(90000), filename)).findings.length, 0);
    const report = await scanner.analyze(Buffer.from(unsafe), AbortSignal.timeout(90000), filename);
    assert.ok(report.findings.some(finding => finding.ruleName === rule && finding.line === 1), JSON.stringify(report));
  }
  await assert.rejects(scanner.analyze(Buffer.from("eval(\n"), AbortSignal.timeout(90000), "invalid.py"), /Semgrep-Analyse fehlgeschlagen/);
});

test("side-by-side Semgrep delegates to the requested version, including old work after an upgrade",
  { skip: !process.env.SEMGREP_TEST_VERSIONS }, async () => {
    const versions = process.env.SEMGREP_TEST_VERSIONS.split(",").map(value => scannerVersionSchema.parse(value));
    assert.ok(new Set(versions).size >= 2, "Supply at least two installed versions.");
    const scanner = new SemgrepAnalyzer();
    for (const version of [...versions, ...versions.toReversed()]) {
      for (const [filename, source, rule] of [
        ["probe.py", "eval(user_input)\n", "python-dynamic-code"],
        ["Probe.java", "class Probe { void run(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); } }\n", "java-process"],
        ["probe.js", "eval(userInput);\n", "javascript-dynamic-code"],
      ]) {
        const report = await scanner.analyze(Buffer.from(source), AbortSignal.timeout(90000), filename, version);
        assert.equal(report.engineVersion, version);
        assert.ok(report.findings.some(finding => finding.ruleName === rule));
      }
    }
  });
