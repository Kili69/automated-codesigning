import type { TokenCredential } from "@azure/identity";
import { z } from "zod";
import { emailSettingsSchema, smtpPasswordVersionSchema, type EmailDraft, type EmailSettings, type ExchangeSetupStatus } from "../email-models.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { PilotInputError } from "./service.js";

export const smtpSecretName = "codesigning-smtp-auth";
export interface SmtpPasswords {
  write(password: string): Promise<string>;
  read(version: string): Promise<string>;
}
export class KeyVaultSmtpPasswords implements SmtpPasswords {
  private readonly origin: string;
  constructor(vaultUri: string, private readonly credential: TokenCredential, private readonly transport: typeof fetch = fetch) {
    const url = new URL(vaultUri);
    if (url.protocol !== "https:" || !/^[a-z0-9-]+\.vault\.azure\.net$/.test(url.hostname)
      || url.username || url.password || url.search || url.hash || url.pathname !== "/") throw new Error("Invalid SMTP vault URI.");
    this.origin = url.origin;
  }
  private async request(path: string, body?: string) {
    const token = await this.credential.getToken("https://vault.azure.net/.default", { abortSignal: AbortSignal.timeout(10000) });
    if (!token) throw new AdministrationUnavailableError("SMTP-Passwortspeicher: Managed-Identity-Token fehlt.");
    const response = await this.transport(`${this.origin}/secrets/${smtpSecretName}${path}?api-version=7.4`, {
      method: body === undefined ? "GET" : "PUT", signal: AbortSignal.timeout(10000), redirect: "error",
      headers: { Authorization: `Bearer ${token.token}`, "Content-Type": "application/json" }, ...(body === undefined ? {} : { body }),
    });
    if (!response.ok) throw new AdministrationUnavailableError(
      `SMTP-Passwortspeicher nicht verfuegbar (HTTP ${response.status}). Secret-bezogene Berechtigungen aus der aktuellen Infrastrukturvorlage pruefen.`);
    return response.json() as Promise<unknown>;
  }
  async write(password: string) {
    const result = z.object({ id: z.url() }).parse(await this.request("", JSON.stringify({ value: password, contentType: "text/plain" })));
    const url = new URL(result.id);
    const version = smtpPasswordVersionSchema.parse(url.pathname.split("/")[3]);
    if (url.origin !== this.origin || url.pathname !== `/secrets/${smtpSecretName}/${version}` || url.search || url.hash) {
      throw new AdministrationUnavailableError("SMTP-Passwortversion konnte nicht bestaetigt werden.");
    }
    return version;
  }
  async read(version: string) {
    const result = z.object({ value: z.string().min(1).max(1024), contentType: z.literal("text/plain") }).parse(
      await this.request(`/${smtpPasswordVersionSchema.parse(version)}`));
    return result.value;
  }
}

export async function prepareEmailSettings(draft: EmailDraft, previous: EmailSettings | undefined, applicationOrigin: string,
  passwords?: SmtpPasswords, now = new Date(), exchangeSetup?: ExchangeSetupStatus): Promise<EmailSettings> {
  if (draft.mode === "exchange") {
    if (!exchangeSetup?.ready) throw new PilotInputError("Exchange Online ist nicht vorbereitet. Setup-Email.ps1 erfolgreich ausfuehren und Einstellungen neu laden.");
    if (draft.sender.toLowerCase() !== exchangeSetup.sender.toLowerCase()) {
      throw new PilotInputError("Den Exchange-Absender ausschliesslich mit Setup-Email.ps1 aendern. Einstellungen neu laden.");
    }
  }
  let smtp = previous?.smtp;
  if (draft.mode === "smtp") {
    if (!draft.smtp) throw new PilotInputError("SMTP-Konfiguration fehlt.");
    const { password, ...fields } = draft.smtp;
    let passwordVersion: string | undefined;
    if (fields.authentication) {
      const unchanged = smtp?.authentication && fields.host === smtp.host && fields.port === smtp.port
        && fields.tls === smtp.tls && fields.username === smtp.username;
      if (password !== undefined) {
        if (!passwords) throw new AdministrationUnavailableError("SMTP-Passwortspeicher ist nicht konfiguriert.");
        passwordVersion = await passwords.write(password);
      } else if (unchanged) passwordVersion = smtp?.passwordVersion;
      if (!passwordVersion) throw new PilotInputError("SMTP-Passwort eingeben. Bei geaendertem Server, Port oder Benutzer erneut eingeben.");
    }
    smtp = { ...fields, ...(passwordVersion ? { passwordVersion } : {}) };
  }
  return emailSettingsSchema.parse({
    enabled: draft.mode !== "none", mode: draft.mode, sender: draft.mode === "exchange" && exchangeSetup?.ready ? exchangeSetup.sender : draft.sender,
    ...(draft.approverAddress ? { approverAddress: draft.approverAddress } : {}), ...(smtp ? { smtp } : {}),
    applicationOrigin, activeFrom: previous?.enabled && draft.mode !== "none" ? previous.activeFrom : now.toISOString(),
  });
}
