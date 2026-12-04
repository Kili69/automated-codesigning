import { z } from "zod";

// These German strings are persisted protocol identifiers, not the output language.
// Translate their presentation without rewriting historical reports or evidence hashes.
export const securityRiskLevels = [
  "Kein Sicherheitsrisiko erkannt",
  "Geringes Sicherheitsrisiko erkannt",
  "Mittleres Sicherheitsrisiko erkannt",
  "Hohes Sicherheitsrisiko erkannt",
] as const;
export const automaticSigningModes = ["manual", "low", "medium", "high", "none"] as const;
export const automaticSigningModeSchema = z.enum(automaticSigningModes);
export type AutomaticSigningMode = z.infer<typeof automaticSigningModeSchema>;
export function resolveAutomaticSigningMode(settings: {
  automaticSigningMode?: AutomaticSigningMode | undefined; automaticSigningEnabled?: boolean | undefined;
}): AutomaticSigningMode {
  return settings.automaticSigningMode ?? (settings.automaticSigningEnabled === false ? "manual" : "medium");
}
// Modes name the manual-intervention threshold: "none" admits every known risk,
// whereas "manual" admits none. Completion/evidence checks belong to ReleaseService.
export function isAutomaticallyApprovableRisk(risk: typeof securityRiskLevels[number] | undefined,
  mode: AutomaticSigningMode = "medium"): boolean {
  const rank = risk === undefined ? -1 : securityRiskLevels.indexOf(risk);
  return rank >= 0 && rank < automaticSigningModes.indexOf(mode);
}

export const legacySecurityRiskLevels = [
  "kein Risiko erkannt",
  "mögliches Sicherheitsrisiko erkannt",
  "wahrscheinliches Risiko erkannt",
  "Sicherheitsrisiko nachgewiesen",
] as const;
export const securityRiskSchema = z.union([z.enum(securityRiskLevels), z.enum(legacySecurityRiskLevels)])
  .transform(value => securityRiskLevels.find(level => level === value)
    ?? securityRiskLevels[legacySecurityRiskLevels.findIndex(level => level === value)]!);
