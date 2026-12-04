import { z } from "zod";
import { logOperational } from "../operations.js";
import { emailSettingsSchema, emailTestRequestSchema, emailTestStatusSchema, type EmailSettings, type EmailTestStatus, type ExchangeSetupStatus } from "../email-models.js";
import type { CloudActor } from "./auth.js";
import { AdminConflictError } from "./access-policy.js";
import { acceptedEmailReceipt, DurableEmailDelivery, EmailRejectedError, EmailUncertainError, type OutcomeMailer } from "./email-notifications.js";
import { prepareEmailSettings, type SmtpPasswords } from "./email-settings.js";
import { isMissingBlob, type AnalysisStore } from "./store.js";
import { PilotForbiddenError, PilotNotFoundError } from "./service.js";
import type { WorkerEventSink } from "../workers/events.js";

const requestSchema = z.object({
  id: z.uuid(), recipient: z.email(), settings: emailSettingsSchema,
  tenantId: z.uuid(), administratorId: z.uuid(), createdAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
}).strict();
export class EmailTests {
  constructor(private readonly store: AnalysisStore, private readonly now = () => new Date(),
    private readonly workerEvents?: WorkerEventSink) {}
  private prefix(id: string) { return `email-tests/${z.uuid().parse(id)}/`; }
  private async optional(path: string) {
    try { return await this.store.get("decisions", path); }
    catch (error) { if (isMissingBlob(error)) return undefined; throw error; }
  }
  async enqueue(input: z.infer<typeof emailTestRequestSchema>, actor: CloudActor, previous: EmailSettings | undefined,
    origin: string, passwords?: SmtpPasswords, exchangeSetup?: ExchangeSetupStatus) {
    if (!actor.roles.includes("Administrator")) throw new PilotForbiddenError("Administrationsrechte erforderlich.");
    const path = `${this.prefix(input.id)}request.json`;
    if (await this.optional(path)) throw new AdminConflictError("Mailtest existiert bereits. Teststatus pruefen, nicht erneut senden.");
    const settings = await prepareEmailSettings(input.settings, previous, origin, passwords, this.now(), exchangeSetup);
    const record = requestSchema.parse({
      id: input.id, recipient: input.recipient, settings, tenantId: actor.tenantId, administratorId: actor.objectId,
      createdAt: this.now().toISOString(), expiresAt: new Date(this.now().getTime() + 900000).toISOString(),
    });
    const bytes = Buffer.from(JSON.stringify(record));
    const publish = await this.workerEvents?.prepare("email-test", input.id);
    await this.store.putIfAbsent("decisions", path, bytes);
    if (!(await this.store.get("decisions", path)).equals(bytes)) throw new AdminConflictError("Mailtest-ID bereits verwendet. Teststatus pruefen.");
    await publish?.();
    return this.status(input.id, actor.tenantId);
  }
  async status(id: string, tenantId: string): Promise<EmailTestStatus> {
    const prefix = this.prefix(id);
    const bytes = await this.optional(`${prefix}request.json`);
    if (!bytes) throw new PilotNotFoundError("Mailtest nicht gefunden.");
    const record = requestSchema.parse(JSON.parse(bytes.toString()));
    if (record.id !== id || record.tenantId !== tenantId) throw new PilotForbiddenError("Falscher Mailtest-Mandant.");
    const accepted = await this.optional(`${prefix}delivery/accepted.json`);
    if (accepted) return { id, state: "ACCEPTED", occurredAt: acceptedEmailReceipt(accepted, record).acceptedAt,
      message: "The mail transport accepted the test message. This is not proof of delivery." };
    const result = await this.optional(`${prefix}result.json`);
    if (result) {
      const value = emailTestStatusSchema.parse(JSON.parse(result.toString()));
      if (value.id !== id) throw new Error("Email test result identity mismatch.");
      return value;
    }
    const started = await this.optional(`${prefix}delivery/1.started.json`);
    const expired = this.now().getTime() > Date.parse(record.expiresAt);
    return emailTestStatusSchema.parse({
      id, state: started ? expired ? "UNCERTAIN" : "SENDING" : expired ? "EXPIRED" : "QUEUED",
      occurredAt: this.now().toISOString(),
      message: started ? "Dispatch started; acceptance is not confirmed. Do not resend without checking mail-server trace."
        : expired ? "Test expired without dispatch. Submit a new test if needed."
        : "Queued for the next signer-job email phase; normal email settings were not changed.",
    });
  }
  async process(id: string, tenantId: string, mailer: OutcomeMailer): Promise<EmailTestStatus> {
    const prefix = this.prefix(id);
    let state = await this.status(id, tenantId);
    if (!["QUEUED", "SENDING"].includes(state.state)) return state;
    const record = requestSchema.parse(JSON.parse((await this.store.get("decisions", `${prefix}request.json`)).toString()));
    try {
      const result = await new DurableEmailDelivery(this.store, mailer, this.now).deliver(`${prefix}delivery/`,
        record, record.settings, async () => ({
          sender: record.settings.sender, recipient: record.recipient, subject: "[Code signing] Email configuration test",
          text: ["This is a test of the email settings entered in Administration.", `Requested at (UTC): ${record.createdAt}`,
            `Test ID: ${id}`, "", "The regular notification configuration was not saved or activated by this test.",
            "Transport acceptance does not guarantee delivery."].join("\n"),
        }), undefined, { correlationId: id, notification: "test" });
      if (result === "waiting") return this.status(id, tenantId);
      state = { id, state: "ACCEPTED", occurredAt: this.now().toISOString(),
        message: "The mail transport accepted the test message. This is not proof of delivery." };
    } catch (error) {
      if (await this.optional(`${prefix}delivery/accepted.json`)) {
        logOperational("signer.mailFailed", { correlationId: id, stage: "email-test" }, error);
        return this.status(id, tenantId);
      }
      logOperational("signer.mailFailed", { correlationId: id, stage: "email-test" }, error);
      state = { id, state: error instanceof EmailUncertainError ? "UNCERTAIN" : "FAILED", occurredAt: this.now().toISOString(),
        message: error instanceof EmailRejectedError || error instanceof EmailUncertainError ? error.message
          : "Email test failed. Check signer-job configuration, SMTP secret permissions and connectivity." };
    }
    const bytes = Buffer.from(JSON.stringify(state));
    await this.store.putIfAbsent("decisions", `${prefix}result.json`, bytes);
    return this.status(id, tenantId);
  }
}
