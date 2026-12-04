import assert from "node:assert/strict";
import { test } from "node:test";
import { auditAnalysisView } from "../src/browser/audit-results.js";
import { securityRiskLevels } from "../src/risk-levels.js";

function submission() {
  const common = { status: "COMPLETED", engineVersion: "test-version", startedAt: "2026-11-04T08:00:00Z",
    finishedAt: "2026-11-04T08:00:01Z", workerPrincipalId: "test-worker" };
  return {
    status: "STORED", manifest: { id: "test-guid", filename: "example.ps1", submittedAt: "2026-11-04T08:00:00Z",
      submitter: { displayName: "Alex Requestor" }, sha256: "a".repeat(64) },
    staticAnalysis: { state: "COMPLETED", report: { ...common, engine: "PSScriptAnalyzer",
      result: { powerShellVersion: "7.4", findings: [{ ruleName: "PSAvoidUsingWriteHost", severity: "Warning", line: 2,
        column: 1, suppressed: true, message: "Use Write-Output" }] } } },
    secretScan: { state: "COMPLETED", report: { ...common, engine: "Gitleaks",
      result: { findings: [{ ruleId: "generic-api-key", startLine: 3, endLine: 3, startColumn: 1, endColumn: 40 }] } } },
    securityAssessment: { state: "COMPLETED", report: { ...common, engine: "AzureAIFoundry", deployment: "code-review", model: "test-model",
      missingScanners: [], inputs: {
        PSScriptAnalyzer: { reportBlobName: "test-guid/psscriptanalyzer.json", reportSha256: "b".repeat(64) },
        Gitleaks: { reportBlobName: "test-guid/gitleaks.json", reportSha256: "c".repeat(64) },
      }, disclaimer: "Keine Sicherheitsgarantie",
      assessment: { risk: "wahrscheinliches Risiko erkannt", codeDescription: "Gibt Text aus.", reasoning: "Scannerbefunde wurden beruecksichtigt.",
        scannerConsiderations: { PSScriptAnalyzer: "Warnung geprueft.", Gitleaks: "Secret-Fundstelle geprueft." },
        findings: [{ risk: "wahrscheinliches Risiko erkannt", line: 2, codeExcerpt: "Write-Host",
          explanation: "Synthetische Testbeschreibung", recommendation: "Pruefen." }] } } },
  };
}

test("auditor view presents both scanners and AI findings, provenance and description", () => {
  const view = auditAnalysisView(submission());
  assert.deepEqual(view.fields[0], ["Audit-GUID", "test-guid"]);
  assert.ok(view.fields.some(([label, value]) => label === "Eingereicht von" && value === "Alex Requestor"));
  const submittedAt = view.fields.find(([label]) => label === "Eingereicht am")?.[1];
  assert.ok(submittedAt?.includes("2026"));
  assert.ok(submittedAt?.endsWith("08:00 UTC"));
  const [pssa, secrets, ai] = view.cards;
  assert.ok(pssa && secrets && ai);
  assert.deepEqual(pssa.tables[0]?.rows[0], ["PSAvoidUsingWriteHost", "Warning", "2", "1", "Ja", "Use Write-Output"]);
  assert.deepEqual(secrets.tables[0]?.rows[0], ["generic-api-key", "3", "3", "1", "40"]);
  assert.ok(ai.fields.some(([label, value]) => label === "Risikostufe" && value === "Mittleres Sicherheitsrisiko erkannt"));
  assert.ok(ai.fields.some(([label, value]) => label === "Codebeschreibung" && value === "Gibt Text aus."));
  assert.ok(ai.fields.some(([label, value]) => label === "Modell" && value === "test-model"));
  assert.ok(ai.fields.some(([label, value]) => label === "Gitleaks Bericht-SHA-256" && value === "c".repeat(64)));
  assert.deepEqual(ai.tables[0]?.rows[0], ["Mittleres Sicherheitsrisiko erkannt", "2", "Write-Host", "Synthetische Testbeschreibung", "Pruefen."]);
});
test("English audit labels leave submitted descriptions, scanner findings and approval comments untouched", t => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, value: { documentElement: { lang: "en" } } });
  t.after(() => {
    if (descriptor) Object.defineProperty(globalThis, "document", descriptor);
    else Reflect.deleteProperty(globalThis, "document");
  });
  const data = { ...submission(), release: { state: "SIGNED", decision: "APPROVE", mode: "MANUAL",
    approverName: "Erika Approver", comment: "Scanner und KI geprueft." } };
  data.securityAssessment.report.assessment.codeDescription = "Kein Chat-Completions-Modell.";
  data.securityAssessment.report.disclaimer = "Statische KI-Bewertung, kein Ausfuehrungs- oder Penetrationstest und keine Sicherheitsgarantie.";
  const view = auditAnalysisView(data);
  assert.ok(view.fields.some(([label, value]) => label === "Submitted by" && value === "Alex Requestor"));
  assert.ok(view.fields.some(([label, value]) => value === "Scanner und KI geprueft." && label !== "Bemerkung zum Approval"));
  assert.ok(view.cards[2]?.fields.some(([label, value]) => value === "Kein Chat-Completions-Modell." && label !== "Codebeschreibung"));
  assert.ok(view.cards[2]?.fields.some(([, value]) => value === "Static AI assessment, not an execution or penetration test and not a security guarantee."));
  assert.ok(view.cards[0]?.tables[0]?.rows[0]?.includes("Use Write-Output"));
  assert.ok(view.cards[2]?.tables[0]?.rows[0]?.includes("Synthetische Testbeschreibung"));
});

test("analysis summary shows AI summary, approval mode, approver name and approval comment", () => {
  const base = { ...submission(), release: { state: "SIGNED", decision: "APPROVE", mode: "MANUAL",
    approverName: "Erika Approver", comment: "Scanner und KI geprueft." } };
  const fields = auditAnalysisView(base).fields;
  assert.ok(fields.some(([label, value]) => label === "KI-Zusammenfassung" && value === "Gibt Text aus.\n\nScannerbefunde wurden beruecksichtigt."));
  assert.ok(fields.some(([label, value]) => label === "Approval" && value === "Approved"));
  assert.ok(fields.some(([label, value]) => label === "Approver" && value === "Erika Approver"));
  assert.ok(fields.some(([label, value]) => label === "Bemerkung zum Approval" && value === "Scanner und KI geprueft."));
  const { approverName: _name, ...automaticRelease } = base.release;
  const automatic = auditAnalysisView({ ...base, release: { ...automaticRelease, mode: "AUTOMATIC",
    comment: "Automatische Freigabe: kein Sicherheitsrisiko erkannt." } }).fields;
  assert.ok(automatic.some(([label, value]) => label === "Approval" && value === "automatische Approval erfolgt"));
  assert.ok(automatic.some(([label, value]) => label === "Bemerkung zum Approval" && value.startsWith("Automatische Freigabe")));
  assert.ok(!automatic.some(([label]) => label === "Approver"));
  const uncertain = auditAnalysisView({ ...base, release: { ...base.release, state: "UNCERTAIN" } }).fields;
  assert.ok(uncertain.some(([label, value]) => label === "Approval" && value === "Nicht bestaetigt; Audit pruefen"));
  assert.ok(!uncertain.some(([label]) => label === "Approver" || label === "Bemerkung zum Approval"));
});

test("approver view groups PSScriptAnalyzer findings by line without losing distinct diagnoses", () => {
  const data = submission();
  const first = data.staticAnalysis.report.result.findings[0]!;
  data.staticAnalysis.report.result.findings = [
    { ...first, line: 31, column: 5, suppressed: false, message: "Expected expression" },
    { ...first, line: 31, column: 6, suppressed: false, message: "Expected expression" },
    { ...first, line: 31, column: 6, ruleName: "UnexpectedToken", severity: "ParseError", message: "Unexpected token" },
    { ...first, line: 32, column: 4, message: "Other line" },
    { ...first, line: 0, column: 0, message: "Unknown line" },
    { ...first, line: 31, column: 5, suppressed: true, message: "Expected expression" },
  ];
  const grouped = auditAnalysisView(data, { groupPssaByLine: true }).cards[0]!;
  const table = grouped.tables[0]!;
  assert.deepEqual(table.headings, ["Zeile", "Befunde"]);
  assert.deepEqual(table.rows.map(row => row[0]), ["31", "32", "Nicht angegeben"]);
  assert.match(table.rows[0]![1]!, /Spalte: 5, 6/);
  assert.match(table.rows[0]![1]!, /Regel: UnexpectedToken/);
  assert.match(table.rows[0]![1]!, /Schweregrad: ParseError/);
  assert.match(table.rows[0]![1]!, /Meldung: Unexpected token/);
  assert.equal((table.rows[0]![1]!.match(/Meldung: Expected expression/g) ?? []).length, 2);
  assert.match(table.rows[0]![1]!, /Unterdrueckt: Ja/);
  assert.match(table.rows[0]![1]!, /Unterdrueckt: Nein/);
  assert.ok(grouped.fields.some(([label, value]) => label === "Befunde" && value === "6"));
  assert.equal(auditAnalysisView(data).cards[0]!.tables[0]!.rows.length, 6);
});

test("unconfirmed reports never become visible as confirmed findings or risk labels", () => {
  const data = submission();
  for (const stage of [data.staticAnalysis, data.secretScan, data.securityAssessment]) stage.state = "UNCERTAIN";
  const view = auditAnalysisView(data);
  for (const card of view.cards) {
    assert.equal(card.state, "UNCERTAIN");
    assert.match(card.message, /Keine bestaetigten Ergebnisse/);
    assert.deepEqual(card.tables, []);
    assert.deepEqual(card.fields, []);
  }
});

test("auditor view preserves all four configured German risk labels", () => {
  for (const risk of securityRiskLevels) {
    const data = submission();
    data.securityAssessment.report.assessment.risk = risk;
    data.securityAssessment.report.assessment.findings = [];
    assert.ok(auditAnalysisView(data).cards[2]?.fields.some(([label, value]) => label === "Risikostufe" && value === risk));
  }
});

test("pending, running, failed, unrequested and missing-manifest evidence is explicit, never a clean scan", () => {
  const data = submission();
  const pending = auditAnalysisView({ ...data, staticAnalysis: { state: "PENDING" }, secretScan: { state: "RUNNING" },
    securityAssessment: { state: "FAILED", report: { ...data.securityAssessment.report, status: "FAILED", error: "Foundry unavailable" } } });
  assert.equal(pending.cards[0]?.message, "Vorgemerkt");
  assert.equal(pending.cards[1]?.message, "Wird analysiert");
  assert.ok(pending.cards[2]?.fields.some(([label, value]) => label === "Fehler" && value === "Foundry unavailable"));
  assert.deepEqual(pending.cards[2]?.tables, []);
  const legacy = auditAnalysisView({ manifest: data.manifest, status: "STORED" });
  assert.ok(legacy.cards.every(card => card.state === "NOT_REQUESTED"));
  const partial = auditAnalysisView({ submissionId: "test-guid", status: "UNCERTAIN" });
  assert.ok(partial.cards.every(card => card.state === "UNCERTAIN" && card.message.includes("Manifest fehlt")));
});

test("empty confirmed scans show zero findings; Gitleaks raw fields are never projected", () => {
  const data = submission();
  const malicious = { ...data.secretScan.report.result.findings[0], Secret: "must-not-show", Match: "must-not-show" };
  const view = auditAnalysisView({ ...data, secretScan: { ...data.secretScan,
    report: { ...data.secretScan.report, result: { findings: [malicious] } } } });
  assert.ok(!JSON.stringify(view).includes("must-not-show"));
  data.staticAnalysis.report.result.findings = [];
  data.secretScan.report.result.findings = [];
  data.securityAssessment.report.assessment.findings = [];
  assert.ok(auditAnalysisView(data).cards.every(card => card.fields.some(([label, value]) => label === "Befunde" && value === "0")));
});

test("malformed analysis data fails visibly instead of silently omitting results", () => {
  const data = submission();
  for (const stage of [
    { state: "UNKNOWN" }, { state: "COMPLETED" },
    { ...data.staticAnalysis, report: { ...data.staticAnalysis.report, engine: "wrong-scanner" } },
    { ...data.staticAnalysis, report: { ...data.staticAnalysis.report, result: { findings: "invalid" } } },
  ]) assert.throws(() => auditAnalysisView({ ...data, staticAnalysis: stage }), /Ungueltige Analysenachweise/);
  assert.throws(() => auditAnalysisView({ ...data, securityAssessment: { ...data.securityAssessment,
    report: { ...data.securityAssessment.report, assessment: { ...data.securityAssessment.report.assessment, risk: "LOW" } } } }),
  /Ungueltige Analysenachweise/);
});
