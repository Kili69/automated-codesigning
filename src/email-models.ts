import { z } from "zod";

export const mailboxSchema = z.email().max(254).regex(/^[\x21-\x7e]+$/);
export const exchangeSetupStatusSchema = z.discriminatedUnion("ready", [
  z.object({ ready: z.literal(true), sender: mailboxSchema, verifiedAt: z.iso.datetime() }).strict(),
  z.object({ ready: z.literal(false), reason: z.enum(["not-prepared", "identity-changed", "installation-unconfirmed"]) }).strict(),
]);
export type ExchangeSetupStatus = z.infer<typeof exchangeSetupStatusSchema>;
export const applicationOriginSchema = z.url().max(2048).refine(value => {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value && !url.username && !url.password;
  } catch { return false; }
}, "HTTPS application origin required, without path, credentials, query or fragment.");
export const emailModes = ["none", "exchange", "smtp"] as const;
export const smtpHostSchema = z.union([z.hostname().max(253), z.ipv4(), z.ipv6()]);
const usernameSchema = z.string().trim().min(1).max(256).regex(/^[^\p{Cc}]+$/u);
const smtpFields = {
  host: smtpHostSchema, port: z.number().int().min(1).max(65535), tls: z.boolean(),
  authentication: z.boolean(), username: usernameSchema.optional(),
};
const passwordSchema = z.string().min(1).max(1024).regex(/^[^\p{Cc}]+$/u);
export const smtpPasswordVersionSchema = z.string().regex(/^[a-f0-9]{32}$/);
export const smtpSettingsSchema = z.object({
  ...smtpFields, passwordVersion: smtpPasswordVersionSchema.optional(),
}).strict().refine(value => value.authentication ? value.tls && Boolean(value.username && value.passwordVersion)
  : value.username === undefined && value.passwordVersion === undefined,
  "SMTP authentication requires STARTTLS, username and a stored password.");
export const smtpDraftSchema = z.object({ ...smtpFields, password: passwordSchema.optional() }).strict()
  .refine(value => value.authentication ? value.tls && Boolean(value.username) : value.username === undefined && value.password === undefined,
    "SMTP authentication requires STARTTLS and a username.");
const senderSchema = z.union([mailboxSchema, z.literal("")]);
const draftFields = {
  mode: z.enum(emailModes), sender: senderSchema, approverAddress: mailboxSchema.optional(), smtp: smtpDraftSchema.optional(),
};
const validDraft = (value: { mode: typeof emailModes[number]; sender: string; smtp?: unknown }) =>
  (value.mode === "none" || Boolean(value.sender)) && (value.mode === "smtp" ? Boolean(value.smtp) : value.smtp === undefined);
export const emailDraftSchema = z.object(draftFields).strict().refine(validDraft, "Sender and provider settings required.");
const requestSchema = z.object({ ...draftFields, revision: z.string().min(1).max(100) }).strict()
  .refine(validDraft, "Sender and provider settings required.");
export const emailSettingsRequestSchema = z.union([
  requestSchema,
  z.object({ revision: z.string().min(1).max(100), enabled: z.boolean(), sender: mailboxSchema }).strict()
    .transform(value => requestSchema.parse({ revision: value.revision, mode: value.enabled ? "exchange" : "none", sender: value.sender })),
]);
export const emailSettingsSchema = z.object({
  enabled: z.boolean(), mode: z.enum(emailModes).optional(), sender: senderSchema, approverAddress: mailboxSchema.optional(),
  smtp: smtpSettingsSchema.optional(), activeFrom: z.iso.datetime(), applicationOrigin: applicationOriginSchema,
}).strict().refine(value => (!value.enabled || Boolean(value.sender))
  && (value.mode === undefined || value.enabled === (value.mode !== "none"))
  && (value.mode !== "smtp" || Boolean(value.smtp)), "Invalid email provider configuration.");
export const emailTestRequestSchema = z.object({
  id: z.uuid(), revision: z.string().min(1).max(100), recipient: mailboxSchema, settings: emailDraftSchema,
}).strict().refine(value => value.settings.mode !== "none", "Select an email provider before testing.");
export const emailTestStatusSchema = z.object({
  id: z.uuid(), state: z.enum(["QUEUED", "SENDING", "ACCEPTED", "FAILED", "UNCERTAIN", "EXPIRED"]),
  occurredAt: z.iso.datetime(), message: z.string().max(500),
}).strict();
export type EmailSettings = z.infer<typeof emailSettingsSchema>;
export type EmailDraft = z.infer<typeof emailDraftSchema>;
export type SmtpSettings = z.infer<typeof smtpSettingsSchema>;
export type EmailTestStatus = z.infer<typeof emailTestStatusSchema>;
export const emailMode = (settings: EmailSettings) => settings.mode ?? (settings.enabled ? "exchange" : "none");

export interface ReleasePendingApproval {
  submissionId: string; tenantId: string; sourceSha256: string;
  filename: string; submittedAt: string; risk: string | undefined;
}

export interface ReleaseEmailOutcome {
  submissionId: string; decisionId: string; sourceSha256: string;
  filename: string; submittedAt: string; completedAt: string;
  tenantId: string; requestorId: string;
  outcome: "SIGNED" | "DENIED"; signatureFormat: "AUTHENTICODE" | "DETACHED" | undefined;
  mode: "AUTOMATIC" | "MANUAL"; approverId: string; approverName: string | undefined; comment: string;
}
