import { z } from "zod";
import { securityRiskLevels } from "../risk-levels.js";
import { staticReportSchema, type StaticAnalysisState } from "./static-analysis.js";
import { secretReportSchema } from "./secret-scan.js";
import { assessmentReportSchema } from "./security-assessment.js";

export const RATING_POLICY_VERSION = "security-rating-v2";
export const ratingPolicyVersionSchema = z.enum(["security-rating-v1", RATING_POLICY_VERSION]);
export const securityRatingSchema = z.object({
  state: z.enum(["PENDING", "RUNNING", "COMPLETED", "FAILED", "UNCERTAIN"]),
  policyVersion: ratingPolicyVersionSchema,
  risk: z.enum(securityRiskLevels).optional(),
}).strict();
export type SecurityRating = z.infer<typeof securityRatingSchema>;
interface Stage { state: StaticAnalysisState; report?: unknown }

export function rateSecurity(
  staticAnalysis?: Stage,
  secretScan?: Stage,
  assessment?: Stage,
): SecurityRating {
  const stages = [staticAnalysis, secretScan, assessment];
  const result = (state: SecurityRating["state"], policyVersion: SecurityRating["policyVersion"] = RATING_POLICY_VERSION): SecurityRating =>
    ({ state, policyVersion });
  if (stages.some(stage => stage?.state === "UNCERTAIN")) return result("UNCERTAIN");
  if (assessment?.state === "FAILED") return result("FAILED");
  if (stages.some(stage => !stage || stage.state === "PENDING" || stage.state === "RUNNING")) {
    return result(stages.some(stage => stage?.state === "RUNNING" || stage?.state === "COMPLETED") ? "RUNNING" : "PENDING");
  }
  if (!staticAnalysis?.report || !secretScan?.report || !assessment?.report) return result("UNCERTAIN");
  const pssa = staticReportSchema.parse(staticAnalysis.report);
  const secrets = secretReportSchema.parse(secretScan.report);
  const ai = assessmentReportSchema.parse(assessment.report);
  if (!ai.assessment) throw new Error("Abgeschlossene KI-Bewertung ohne Ergebnis.");
  const legacyPolicy = ["scanner-review-v1", "scanner-review-v2", "scanner-review-v3"].includes(ai.engineVersion);
  const policyVersion = legacyPolicy ? "security-rating-v1" : RATING_POLICY_VERSION;
  let rank = securityRiskLevels.indexOf(ai.assessment.risk);
  if (staticAnalysis.state === "FAILED" || secretScan.state === "FAILED" || ai.missingScanners.length) rank = Math.max(rank, 1);
  for (const finding of pssa.result?.findings ?? []) {
    if (legacyPolicy) {
      rank = Math.max(rank, finding.severity === "Error" || finding.severity === "ParseError" ? 2 : finding.severity === "Warning" ? 1 : 0);
    } else if (finding.severity === "ParseError" || (pssa.engine === "Semgrep" && finding.severity === "Error")) {
      rank = Math.max(rank, 2);
    } else if (pssa.engine === "Semgrep" && finding.severity === "Warning") {
      // Semgrep uses only curated security rules, unlike PSSA style diagnostics.
      rank = Math.max(rank, 1);
    }
  }
  if (secrets.result?.findings.length) rank = 3;
  return { ...result("COMPLETED", policyVersion), risk: securityRiskLevels[rank]! };
}
