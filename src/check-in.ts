export const MAX_DESCRIPTION_LENGTH = 4000;
export const MAX_DEPARTMENT_LENGTH = 120;
export interface CheckInListItem {
  id: string;
  filename: string;
  submittedAt: string;
  description: string;
  department: string;
}
export function isCheckInListItem(value: unknown): value is CheckInListItem {
  return typeof value === "object" && value !== null
    && "id" in value && typeof value.id === "string"
    && "filename" in value && typeof value.filename === "string"
    && "submittedAt" in value && typeof value.submittedAt === "string" && Number.isFinite(Date.parse(value.submittedAt))
    && "description" in value && typeof value.description === "string"
    && "department" in value && typeof value.department === "string";
}
export function checkInListItemFromManifest(value: unknown): CheckInListItem {
  if (typeof value !== "object" || value === null) throw new Error("Ungueltige Check-in-Angaben vom Server.");
  const details = "checkIn" in value ? value.checkIn : undefined;
  if (details !== undefined && (typeof details !== "object" || details === null
    || !("description" in details) || !("department" in details))) {
    throw new Error("Ungueltige Check-in-Angaben vom Server.");
  }
  const item = { ...value, description: details === undefined ? "" : details.description,
    department: details === undefined ? "" : details.department };
  if (!isCheckInListItem(item)) throw new Error("Ungueltige Check-in-Angaben vom Server.");
  return { id: item.id, filename: item.filename, submittedAt: item.submittedAt,
    description: item.description, department: item.department };
}
export const checkInStages = [
  { key: "upload", label: "Upload", englishLabel: "Upload" },
  { key: "staticAnalysis", label: "Statische Codeanalyse", englishLabel: "Static code analysis" },
  { key: "securityAssessment", label: "KI-Analyse", englishLabel: "AI analysis" },
  { key: "securityRating", label: "Sicherheitsbewertung", englishLabel: "Security rating" },
  { key: "approval", label: "Approval", englishLabel: "Approval" },
  { key: "signing", label: "Signierung", englishLabel: "Signing" },
] as const;
export type CheckInStepState = "pending" | "active" | "complete" | "error" | "uncertain";

export function checkInWorkflow(upload: CheckInStepState, staticAnalysis: CheckInStepState = "pending", securityAssessment: CheckInStepState = "pending") {
  return { upload, staticAnalysis, securityAssessment, securityRating: "pending", approval: "pending", signing: "pending" } as const;
}
