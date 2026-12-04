import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import nodemailer, { type Transporter } from "nodemailer";
import type SMTPTransport from "nodemailer/lib/smtp-transport/index.js";
import { emailMode, mailboxSchema, type EmailSettings } from "../email-models.js";
import { EmailRejectedError, EmailUncertainError, GraphOutcomeMailer, type OutcomeEmail, type OutcomeMailer } from "./email-notifications.js";
import type { SmtpPasswords } from "./email-settings.js";

type TransportFactory = (options: SMTPTransport.Options) => Pick<Transporter<SMTPTransport.SentMessageInfo>, "sendMail" | "close">;
type ResolveHost = (host: string) => Promise<{ address: string; family: number }[]>;
const blocked = new BlockList();
blocked.addAddress("168.63.129.16", "ipv4");
for (const [address, prefix] of [["0.0.0.0", 8], ["127.0.0.0", 8], ["169.254.0.0", 16], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) {
  blocked.addSubnet(address, prefix, "ipv4");
}
for (const [address, prefix] of [["::", 128], ["::1", 128], ["fe80::", 10], ["ff00::", 8]] as const) blocked.addSubnet(address, prefix, "ipv6");
export function allowedSmtpAddress(address: string) {
  const family = isIP(address);
  return family !== 0 && !blocked.check(address, family === 4 ? "ipv4" : "ipv6");
}

export class ConfiguredOutcomeMailer implements OutcomeMailer {
  constructor(private readonly graph: GraphOutcomeMailer, private readonly passwords: SmtpPasswords,
    private readonly createTransport: TransportFactory = options => nodemailer.createTransport(options),
    private readonly resolve: ResolveHost = host => lookup(host, { all: true })) {}
  user(id: string) { return this.graph.user(id); }
  async send(message: OutcomeEmail, requestId: string, settings?: EmailSettings) {
    if (!settings || !settings.enabled) throw new EmailRejectedError(null, 600, "Email provider is disabled.");
    if (emailMode(settings) === "exchange") return this.graph.send(message, requestId);
    const smtp = settings.smtp;
    if (emailMode(settings) !== "smtp" || !smtp) throw new EmailRejectedError(null, 600, "SMTP configuration is missing.");
    let timer: ReturnType<typeof setTimeout> | undefined;
    let addresses: { address: string; family: number }[];
    try {
      addresses = isIP(smtp.host) ? [{ address: smtp.host, family: isIP(smtp.host) }] : await Promise.race([
        this.resolve(smtp.host),
        new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new Error("SMTP DNS timeout.")), 10000); }),
      ]);
    } catch { throw new EmailRejectedError(null, 600, "SMTP host could not be resolved before dispatch."); }
    finally { clearTimeout(timer); }
    if (!addresses.length || addresses.some(value => !allowedSmtpAddress(value.address))) {
      throw new EmailRejectedError(null, 600, "SMTP host resolves to a prohibited address (loopback, link-local, metadata or multicast).");
    }
    if (smtp.authentication && (!smtp.tls || !smtp.username || !smtp.passwordVersion)) {
      throw new EmailRejectedError(null, 600, "SMTP authentication requires STARTTLS and saved credentials.");
    }
    let password: string | undefined;
    try { password = smtp.authentication ? await this.passwords.read(smtp.passwordVersion!) : undefined; }
    catch { throw new EmailRejectedError(null, 600, "SMTP password unavailable before dispatch; verify secret version, secret-specific permissions and connectivity."); }
    const transport = this.createTransport({
      // Pin the validated address; retain the configured hostname for certificate verification.
      host: addresses[0]!.address, port: smtp.port, secure: false, requireTLS: smtp.tls, ignoreTLS: !smtp.tls,
      tls: { ...(isIP(smtp.host) ? {} : { servername: smtp.host }), rejectUnauthorized: true, minVersion: "TLSv1.2" },
      ...(smtp.authentication ? { auth: { user: smtp.username!, pass: password! } } : {}),
      connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 10000, dnsTimeout: 10000,
      logger: false, debug: false, disableFileAccess: true, disableUrlAccess: true,
    });
    try {
      const sender = mailboxSchema.parse(message.sender);
      const recipient = mailboxSchema.parse(message.recipient);
      const result = await transport.sendMail({
        from: sender, to: recipient, envelope: { from: sender, to: [recipient] }, subject: message.subject, text: message.text,
        messageId: `<${requestId}@codesigning.invalid>`, headers: { "X-CodeSigning-Notification-Id": requestId },
        disableFileAccess: true, disableUrlAccess: true,
      });
      if (result.accepted.length !== 1 || result.rejected.length) throw new EmailUncertainError("SMTP acceptance could not be confirmed; inspect mail-server trace before resending.");
    } catch (error) {
      if (error instanceof EmailUncertainError) throw error;
      const status: unknown = error && typeof error === "object" && "responseCode" in error ? error.responseCode : undefined;
      const code: unknown = error && typeof error === "object" && "code" in error ? error.code : undefined;
      const command: unknown = error && typeof error === "object" && "command" in error ? error.command : undefined;
      if (typeof status === "number" && status >= 400 && status < 600) {
        throw new EmailRejectedError(status, 600, `SMTP server rejected the message (SMTP ${status}); verify relay/authentication permissions.`);
      }
      if (["EAUTH", "ETLS", "EDNS", "EENVELOPE"].includes(String(code))
        || typeof command === "string" && /^(EHLO|HELO|STARTTLS|AUTH(?: |$)|MAIL FROM|RCPT TO)/.test(command)) {
        throw new EmailRejectedError(null, 600, "SMTP connection, TLS, authentication or envelope failed before message acceptance.");
      }
      throw new EmailUncertainError("SMTP send outcome unknown; inspect mail-server trace before any resend.");
    } finally { transport.close(); }
  }
}
