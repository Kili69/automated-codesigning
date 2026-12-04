import { createHash, randomUUID } from "node:crypto";
import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { emailMode, emailSettingsSchema, mailboxSchema, type ReleaseEmailOutcome, type EmailSettings, type ReleasePendingApproval } from "../email-models.js";
import { logOperational } from "../operations.js";
import type { OperationalContext } from "../operational-models.js";
import { translateServiceMessage } from "../i18n.js";
import type { AccessPolicyReader } from "./access-policy.js";
import { isMissingBlob, type AnalysisStore } from "./store.js";

export interface OutcomeEmail { sender: string; recipient: string; subject: string; text: string }
export interface OutcomeMailer {
  user(id: string): Promise<{ displayName: string; mail: string | null }>;
  send(message: OutcomeEmail, requestId: string, settings?: EmailSettings): Promise<void>;
}
export class EmailRejectedError extends Error {
  constructor(readonly status: number | null, readonly retryAfterSeconds = 600, message?: string) {
    super(message ?? (status === null ? "Email not sent: Graph credential token unavailable."
      : `Email not accepted (HTTP ${status}); verify Graph/Exchange permissions, mailbox and throttling.`));
  }
}
export class EmailUncertainError extends Error {}

export class GraphOutcomeMailer implements OutcomeMailer {
  constructor(private readonly credential: TokenCredential, private readonly transport: typeof fetch = fetch) {}
  private async token() {
    const token = await this.credential.getToken("https://graph.microsoft.com/.default", { abortSignal: AbortSignal.timeout(10000) });
    if (!token) throw new Error("Graph email token unavailable.");
    return token.token;
  }
  async user(id: string) {
    const userId = z.uuid().parse(id);
    const response = await this.transport(`https://graph.microsoft.com/v1.0/users/${userId}?$select=id,displayName,mail`, {
      signal: AbortSignal.timeout(10000), redirect: "error", headers: { Authorization: `Bearer ${await this.token()}` },
    });
    if (!response.ok) throw new Error(`Notification user lookup failed (HTTP ${response.status}). Verify User.Read.All and the user's mail property.`);
    const user = z.object({ id: z.uuid(), displayName: z.string().trim().min(1).max(256), mail: mailboxSchema.nullable() })
      .parse(await response.json());
    if (user.id.toLowerCase() !== userId.toLowerCase()) throw new Error("Notification user identity mismatch.");
    return { displayName: user.displayName, mail: user.mail };
  }
  async send(message: OutcomeEmail, requestId: string) {
    let token: string;
    try { token = await this.token(); }
    catch { throw new EmailRejectedError(null); }
    let response: Response;
    try {
      response = await this.transport(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(mailboxSchema.parse(message.sender))}/sendMail`, {
        method: "POST", signal: AbortSignal.timeout(10000), redirect: "error",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "client-request-id": requestId },
        body: JSON.stringify({ message: {
          subject: message.subject, body: { contentType: "Text", content: message.text },
          toRecipients: [{ emailAddress: { address: mailboxSchema.parse(message.recipient) } }],
          internetMessageHeaders: [{ name: "x-codesigning-notification-id", value: requestId }],
        }, saveToSentItems: true }),
      });
    } catch { throw new EmailUncertainError("Email send outcome unknown; inspect Exchange message trace before any manual resend."); }
    if (response.status === 202) return;
    if (response.status >= 400 && response.status < 500) {
      const retry = response.headers.get("retry-after");
      const seconds = retry && /^\d+$/.test(retry) ? Number(retry)
        : retry ? Math.ceil((Date.parse(retry) - Date.now()) / 1000) : 600;
      throw new EmailRejectedError(response.status, Number.isFinite(seconds) ? Math.min(604800, Math.max(60, seconds)) : 600);
    }
    throw new EmailUncertainError(`Email acceptance not confirmed (HTTP ${response.status}); inspect Exchange message trace before any manual resend.`);
  }
}

export function outcomeEmail(outcome: ReleaseEmailOutcome, settings: EmailSettings, recipient: string, approverName: string): OutcomeEmail {
  const signed = outcome.outcome === "SIGNED";
  const lines = [
    signed ? "Your code-signing request has been signed." : "Your code-signing request has been rejected.",
    "", `Filename: ${outcome.filename}`, `Check-in timestamp (UTC): ${outcome.submittedAt}`,
    `Check-in ID: ${outcome.submissionId}`, `Completed at (UTC): ${outcome.completedAt}`,
    `Approval: ${outcome.mode === "AUTOMATIC" ? "Automatic approval (no human approver)" : "Manual"}`,
    `Approver: ${outcome.mode === "AUTOMATIC" ? "Code-signing system (automatic approval)" : approverName}`,
    "Approver comment:", outcome.mode === "AUTOMATIC" ? translateServiceMessage(outcome.comment, "en") : outcome.comment,
  ];
  if (signed) {
    const base = `${settings.applicationOrigin}/api/submissions/${encodeURIComponent(outcome.submissionId)}`;
    lines.push("", `${outcome.signatureFormat === "DETACHED" ? "Download signature" : "Download signed file"}: ${base}/signed`);
    if (outcome.signatureFormat === "DETACHED") lines.push(`Download original file: ${base}/original`);
    lines.push("Sign in with the account used for check-in. Existing requestor permissions are required.");
  }
  lines.push("", "This is an automated notification from Automated Code signature.");
  return { sender: settings.sender, recipient, subject: `[Code signing] ${signed ? "Signed" : "Rejected"}: ${outcome.filename}`, text: lines.join("\n") };
}

const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const startedSchema = z.object({
  requestId: z.uuid(), outcomeSha256: z.string().regex(/^[a-f0-9]{64}$/),
  startedAt: z.iso.datetime(), messageSha256: z.string().regex(/^[a-f0-9]{64}$/),
}).strict();
const acceptedSchema = startedSchema.extend({ acceptedAt: z.iso.datetime() }).strict();
const rejectedSchema = startedSchema.extend({ status: z.number().int().nullable(), retryAt: z.iso.datetime() }).strict();
export function acceptedEmailReceipt(bytes: Buffer, identity: unknown) {
  const receipt = acceptedSchema.parse(JSON.parse(bytes.toString()));
  if (receipt.outcomeSha256 !== hash(identity)) throw new Error("Email receipt outcome mismatch.");
  return receipt;
}

/**
 * Persist dispatch intent before the external, non-idempotent mail operation.
 * An accepted receipt suppresses repeats; a started attempt without confirmed rejection
 * blocks automatic resend. A Blob lease cannot provide exactly-once provider delivery.
 */
export class DurableEmailDelivery {
  constructor(private readonly store: AnalysisStore, private readonly mailer: OutcomeMailer, private readonly now = () => new Date()) {}

  private async optional(path: string) {
    try { return await this.store.get("decisions", path); }
    catch (error) { if (isMissingBlob(error)) return undefined; throw error; }
  }
  private async record(path: string, value: unknown) {
    const bytes = Buffer.from(JSON.stringify(value));
    await this.store.putIfAbsent("decisions", path, bytes);
    if (!(await this.store.get("decisions", path)).equals(bytes)) throw new Error("Email attempt receipt mismatch.");
  }
  async deliver(prefix: string, identity: unknown, settings: EmailSettings, prepare: () => Promise<OutcomeEmail | undefined>,
    waiting?: (seconds: number) => void,
    context: Pick<OperationalContext, "correlationId" | "notification"> = {}): Promise<"accepted" | "waiting"> {
    const outcomeSha256 = hash(identity);
    const accepted = await this.optional(`${prefix}accepted.json`);
    if (accepted) {
      acceptedEmailReceipt(accepted, identity);
      return "accepted";
    }
    await this.store.putIfAbsent("decisions", `${prefix}lock`, Buffer.alloc(0));
    const lease = await this.store.tryLease("decisions", `${prefix}lock`);
    if (!lease) return "waiting";
    const startedAt = this.now().getTime();
    const trace: OperationalContext = { ...context, emailProvider: emailMode(settings), stage: "emailPreparation" };
    let dispatchStarted = false;
    try {
      const completed = await this.optional(`${prefix}accepted.json`);
      if (completed) {
        acceptedEmailReceipt(completed, identity);
        return "accepted";
      }
      let attempt = 1;
      for (; attempt <= 5; attempt++) {
        const started = await this.optional(`${prefix}${attempt}.started.json`);
        if (!started) break;
        const start = startedSchema.parse(JSON.parse(started.toString()));
        trace.requestId = start.requestId; trace.attempt = attempt;
        if (start.outcomeSha256 !== outcomeSha256) throw new Error("Email attempt outcome mismatch.");
        const rejected = await this.optional(`${prefix}${attempt}.rejected.json`);
        if (!rejected) throw new EmailUncertainError(`Email attempt ${start.requestId} has no confirmed receipt. Inspect mail-server trace; automatic resend blocked.`);
        const failure = rejectedSchema.parse(JSON.parse(rejected.toString()));
        if (failure.requestId !== start.requestId || failure.outcomeSha256 !== start.outcomeSha256
          || failure.messageSha256 !== start.messageSha256) throw new Error("Email rejection receipt mismatch.");
        if (Date.parse(failure.retryAt) > this.now().getTime()) {
          waiting?.(Math.ceil((Date.parse(failure.retryAt) - this.now().getTime()) / 1000));
          return "waiting";
        }
      }
      if (attempt > 5) throw new Error("Email retry limit reached (5 attempts). Inspect email-notifications receipts and mail-server trace.");
      const message = await prepare();
      if (!message) return "waiting";
      await lease.renew();
      const start = { requestId: randomUUID(), outcomeSha256, messageSha256: hash(message), startedAt: this.now().toISOString() };
      trace.requestId = start.requestId; trace.attempt = attempt; trace.stage = "emailReceipt";
      // Persist before the non-idempotent send: a crash in the acceptance window must never trigger a blind resend.
      await this.record(`${prefix}${attempt}.started.json`, start);
      await lease.renew();
      trace.stage = "emailDispatch";
      logOperational("signer.mailStarted", trace);
      dispatchStarted = true;
      try { await this.mailer.send(message, start.requestId, settings); }
      catch (error) {
        if (error instanceof EmailRejectedError) {
          trace.stage = "emailReceipt";
          await this.record(`${prefix}${attempt}.rejected.json`, { ...start, status: error.status,
            retryAt: new Date(this.now().getTime() + error.retryAfterSeconds * 1000).toISOString() });
          trace.stage = "emailDispatch";
        }
        throw error;
      }
      trace.stage = "emailReceipt";
      await this.record(`${prefix}accepted.json`, { ...start, acceptedAt: this.now().toISOString() });
      logOperational("signer.mailAccepted", { ...trace, durationMs: Math.max(0, this.now().getTime() - startedAt) });
      return "accepted";
    } catch (error) {
      const uncertain = error instanceof EmailUncertainError || dispatchStarted && !(error instanceof EmailRejectedError);
      logOperational(uncertain ? "signer.mailUnconfirmed" : error instanceof EmailRejectedError ? "signer.mailRejected" : "signer.mailFailed", {
        ...trace, durationMs: Math.max(0, this.now().getTime() - startedAt),
        ...(uncertain ? { failure: "uncertain" } : {}),
        ...(error instanceof EmailRejectedError ? {
          retryAfterSeconds: error.retryAfterSeconds,
          ...(error.status === null ? {} : { transportStatus: error.status,
            ...(trace.emailProvider === "exchange" ? { httpStatus: error.status } : {}) }),
        } : {}),
      }, error);
      throw error;
    } finally { await lease.release(); }
  }

}

export class OutcomeEmailWorker {
  private readonly delivery: DurableEmailDelivery;
  constructor(store: AnalysisStore, private readonly policies: AccessPolicyReader,
    private readonly outcomes: {
      notificationOutcome(id: string, tenantId: string, after: string): Promise<ReleaseEmailOutcome | undefined>;
      pendingApproval?(id: string, tenantId: string): Promise<ReleasePendingApproval | undefined>;
    }, private readonly mailer: OutcomeMailer, private readonly tenantId: string, now = () => new Date()) {
    this.delivery = new DurableEmailDelivery(store, mailer, now);
  }
  private async configurationCurrent(revision: string) {
    const policy = await this.policies.read();
    if (policy.warning) throw new Error("Email settings are unconfirmed.");
    return policy.revision === revision;
  }
  async process(id: string, waiting?: (seconds: number) => void): Promise<"accepted" | "waiting" | undefined> {
    const policy = await this.policies.read();
    if (policy.warning) throw new Error("Email settings are unconfirmed.");
    if (!policy.groups.emailNotifications?.enabled) return;
    const settings = emailSettingsSchema.parse(policy.groups.emailNotifications);
    const submissionId = z.uuid().parse(id);
    const outcome = await this.outcomes.notificationOutcome(submissionId, this.tenantId, settings.activeFrom);
    if (outcome) {
      if (outcome.tenantId !== this.tenantId || outcome.submissionId !== submissionId) throw new Error("Email outcome identity mismatch.");
      if (Date.parse(outcome.completedAt) <= Date.parse(settings.activeFrom)) return;
      return this.delivery.deliver(`email-notifications/${submissionId}/${outcome.outcome.toLowerCase()}/`, outcome, settings, async () => {
        const user = await this.mailer.user(outcome.requestorId);
        if (!user.mail) throw new Error("Check-in user has no deliverable Entra mail address; notification not sent.");
        const name = outcome.mode === "MANUAL" ? outcome.approverName ?? (await this.mailer.user(outcome.approverId)).displayName : "";
        if (!await this.configurationCurrent(policy.revision)) return undefined;
        return outcomeEmail(outcome, settings, user.mail, name);
      }, waiting, { correlationId: submissionId, notification: outcome.outcome === "SIGNED" ? "signed" : "denied" });
    }
    if (!settings.approverAddress || !this.outcomes.pendingApproval) return;
    const pending = await this.outcomes.pendingApproval(submissionId, this.tenantId);
    if (!pending) return;
    if (pending.tenantId !== this.tenantId || pending.submissionId !== submissionId) throw new Error("Email pending identity mismatch.");
    return this.delivery.deliver(`email-notifications/${submissionId}/pending/`,
      { submissionId, sourceSha256: pending.sourceSha256 }, settings, async () => {
        const current = await this.outcomes.pendingApproval!(submissionId, this.tenantId);
        if (!current || !await this.configurationCurrent(policy.revision)) return undefined;
        return {
          sender: settings.sender, recipient: settings.approverAddress!,
          subject: `[Code signing] Approval required: ${current.filename}`,
          text: ["A code-signing request is awaiting manual approval.", "", `Filename: ${current.filename}`,
            `Check-in timestamp (UTC): ${current.submittedAt}`, `Check-in ID: ${submissionId}`,
            `Security risk: ${current.risk ? translateServiceMessage(current.risk, "en") : "Analysis requires manual review"}`,
            "", `Review request: ${settings.applicationOrigin}/approvals`,
            "Sign in with an authorized approver account. This email does not grant approval permissions.",
            "", "This request is notified once; no reminder emails are sent."].join("\n"),
        };
      }, waiting, { correlationId: submissionId, notification: "approval" });
  }
}
