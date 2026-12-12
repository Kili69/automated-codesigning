import { createHash } from "node:crypto";
import type { SimulationManifest } from "./submission-simulation.js";
import { isPowerShellFileName } from "./models.js";

export const SECURITY_SCENARIOS = [
  "standard", "ai-medium", "ai-high", "ai-critical", "sast-high", "sast-critical",
  "secret", "malware", "incomplete", "hash-mismatch"
] as const;
export type SecurityScenario = typeof SECURITY_SCENARIOS[number];
export type SecurityDecision = "BLOCK" | "SECURITY_REVIEW" | "STANDARD_APPROVAL";
export type Risk = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface SecurityFinding {
  id: string;
  category: "sast" | "secret" | "malware";
  severity: Risk;
  description: string;
  synthetic: true;
}

export interface SecurityReport {
  mode: "simulation";
  scenario: SecurityScenario;
  submissionId: string;
  commitId: string;
  sha256: string;
  actualSha256: string;
  snapshotVerified: boolean;
  scannerVersion: "fixture-v1";
  policyVersion: "slides-v1";
  promptVersion: "simulation-only-v1";
  model: null;
  sourceExecuted: false;
  sourceSentToAI: false;
  checks: {
    name: string;
    status: "SIMULATED" | "INCOMPLETE" | "SKIPPED";
    note: string;
  }[];
  findings: SecurityFinding[];
  ai: { status: "SIMULATED" | "SKIPPED"; risk: Risk | null; note: string };
  decision: SecurityDecision;
  reason: string;
  approval: "NOT_PERFORMED";
  signingAllowed: false;
}

export function isSecurityScenario(value: unknown): value is SecurityScenario {
  return typeof value === "string" && SECURITY_SCENARIOS.some(scenario => scenario === value);
}

export function decideSecurityPolicy(
  snapshotVerified: boolean,
  complete: boolean,
  findings: readonly SecurityFinding[],
  aiRisk: Risk | null
): { decision: SecurityDecision; reason: string } {
  if (!snapshotVerified) return { decision: "BLOCK", reason: "Snapshot-Hash weicht vom Manifest ab." };
  if (!complete) return { decision: "BLOCK", reason: "Pruefung unvollstaendig; keine Freigabe." };
  if (findings.some(f => f.category === "secret" || f.category === "malware" || f.severity === "CRITICAL")) {
    return { decision: "BLOCK", reason: "Malware, Secret oder Critical-SAST laut Testszenario." };
  }
  if (aiRisk === null) return { decision: "BLOCK", reason: "KI-Bewertung fehlt." };
  if (aiRisk === "HIGH" || aiRisk === "CRITICAL") {
    return { decision: "SECURITY_REVIEW", reason: "Hohes/kritisches KI-Risiko: menschlicher Security Review erforderlich." };
  }
  return { decision: "STANDARD_APPROVAL", reason: "Standardfreigabe durch einen Menschen erforderlich; keine Auto-Signierung." };
}

export function simulateSecurity(
  manifest: SimulationManifest, commitId: string, snapshot: Buffer, scenario: SecurityScenario
): SecurityReport {
  const actualSha256 = createHash("sha256").update(snapshot).digest("hex");
  const snapshotVerified = snapshot.length === manifest.sizeBytes && actualSha256 === manifest.sha256;
  const findings: SecurityFinding[] = [];
  if (snapshotVerified) {
    const category = scenario === "secret" ? "secret" : scenario === "malware" ? "malware"
      : scenario === "sast-high" || scenario === "sast-critical" ? "sast" : undefined;
    if (category) findings.push({
      id: `fixture-${scenario}`, category,
      severity: scenario === "sast-high" ? "HIGH" : "CRITICAL",
      description: "Synthetischer Testbefund; NICHT aus dem eingereichten Code abgeleitet. Keine reale Fundstelle.",
      synthetic: true
    });
  }
  const staticBlocked = !snapshotVerified || scenario === "incomplete" ||
    findings.some(f => f.category !== "sast" || f.severity === "CRITICAL");
  const risk = staticBlocked ? null : scenario === "ai-medium" ? "MEDIUM" : scenario === "ai-high" ? "HIGH" : scenario === "ai-critical" ? "CRITICAL" : "LOW";
  const languageScanner = isPowerShellFileName(manifest.filename) ? "PSScriptAnalyzer + Risiko-Regeln"
    : manifest.filename.toLowerCase().endsWith(".js") ? "JavaScript SAST"
      : manifest.filename.toLowerCase().endsWith(".py") ? "Bandit" : "Java SAST / CodeQL";
  const checks: SecurityReport["checks"] = [
    languageScanner, "Secret-Scan", "Dependency-Scan", "Malware-Scan"
  ].map(name => ({
    name,
    status: !snapshotVerified ? "SKIPPED" : scenario === "incomplete" ? "INCOMPLETE" : "SIMULATED",
    note: "Kein Tool ausgefuehrt. Nur Testszenario; keine Sicherheitszusage. Dependency-Kontext einer Einzeldatei ist unvollstaendig."
  }));
  return {
    mode: "simulation", scenario, submissionId: manifest.submissionId, commitId,
    sha256: manifest.sha256, actualSha256, snapshotVerified,
    scannerVersion: "fixture-v1", policyVersion: "slides-v1", promptVersion: "simulation-only-v1",
    model: null, sourceExecuted: false, sourceSentToAI: false,
    checks, findings,
    ai: {
      status: staticBlocked ? "SKIPPED" : "SIMULATED", risk,
      note: staticBlocked ? "Nach blockierender/unvollstaendiger statischer Stufe nicht aufgerufen."
        : "Nur vorgegebene Risikostufe; kein Modell und keine echte Codeanalyse."
    },
    ...decideSecurityPolicy(snapshotVerified, scenario !== "incomplete", findings, risk),
    approval: "NOT_PERFORMED", signingAllowed: false
  };
}
