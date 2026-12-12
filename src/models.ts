export const MAX_FILE_BYTES = 1_048_576;
export const POWERSHELL_EXTENSIONS = [".ps1", ".psm1", ".psd1"] as const;
export const ALLOWED_EXTENSIONS = [...POWERSHELL_EXTENSIONS, ".java", ".py", ".js"] as const;
export const SUBMISSION_REPOSITORY = "Kili69/automated-codesigning-submissions";

export function isAllowedFileName(value: unknown): value is string {
  return typeof value === "string" && value.length <= 204
    && /^[a-zA-Z0-9][a-zA-Z0-9._ -]{0,199}\.(ps1|psm1|psd1|java|py|js)$/i.test(value);
}

export function isPowerShellFileName(filename: string): boolean {
  return POWERSHELL_EXTENSIONS.some(extension => filename.toLowerCase().endsWith(extension));
}

export type AppRole = "Submitter" | "Audit.Reader";
export type FileExtension = (typeof ALLOWED_EXTENSIONS)[number];

export interface AuthenticatedSubmitter {
  tenantId: string;
  objectId: string;
  roles: readonly AppRole[];
}

export interface Submission {
  id: string;
  originalFileName: string;
  extension: FileExtension;
  sizeBytes: number;
  sha256: string;
  submittedAt: string;
  submitter: AuthenticatedSubmitter;
  repository: typeof SUBMISSION_REPOSITORY;
  repositoryPath: string;
  commitSha: string;
}

export interface AuditEvent {
  id: string;
  occurredAt: string;
  actor: AuthenticatedSubmitter;
  submissionId: string;
  action: "submission.accepted" | "submission.rejected";
  sha256: string;
}
