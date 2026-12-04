export type Language = "de" | "en";

export function isLanguage(value: unknown): value is Language {
  return value === "de" || value === "en";
}

export function languageFromCookie(cookie: string | undefined): Language {
  const value = cookie?.split(";").map(part => part.trim())
    .find(part => part.startsWith("ui-language="))?.slice("ui-language=".length);
  return isLanguage(value) ? value : "de";
}

export function createTranslator(language: Language) {
  return (german: string, english: string): string => language === "en" ? english : german;
}

export function browserLanguage(): Language {
  return typeof document !== "undefined" && document.documentElement.lang === "en" ? "en" : "de";
}

export function browserLocale(): "de-DE" | "en-GB" {
  return browserLanguage() === "en" ? "en-GB" : "de-DE";
}

export function translate(german: string, english: string): string {
  return createTranslator(browserLanguage())(german, english);
}

const serviceMessages: Readonly<Record<string, string>> = {
  "Betriebsprotokoll ist nicht konfiguriert.": "Operational logging is not configured.",
  "Betriebsprotokoll nicht verfügbar. Workspace, Leserechte und Log-Weiterleitung prüfen; neue Logs können einige Minuten benötigen.": "Operational logs are unavailable. Check the workspace, read permissions and log forwarding; new logs can take a few minutes to appear.",
  "Exchange Online ist nicht vorbereitet. Setup-Email.ps1 erfolgreich ausfuehren und Einstellungen neu laden.": "Exchange Online is not prepared. Complete Setup-Email.ps1 successfully and reload settings.",
  "Den Exchange-Absender ausschliesslich mit Setup-Email.ps1 aendern. Einstellungen neu laden.": "Change the Exchange sender exclusively with Setup-Email.ps1. Reload settings.",
  "Exchange-Setup-Status: Azure-Token fehlt.": "Exchange setup status: Azure token missing.",
  "Automatische Freigabe: kein Sicherheitsrisiko erkannt.": "Automatic approval: no security risk detected.",
  "Automatische Freigabe: geringes Sicherheitsrisiko erkannt.": "Automatic approval: low security risk detected.",
  "Automatische Freigabe: mittleres Sicherheitsrisiko erkannt.": "Automatic approval: medium security risk detected.",
  "Automatische Freigabe: hohes Sicherheitsrisiko erkannt.": "Automatic approval: high security risk detected.",
  "Falsches Passwort": "Incorrect password",
  "Kein Chat-Completions-Modell.": "Not a chat-completions model.",
  "Modellversion ist abgelaufen.": "This model version has expired.",
  "Keine freigegebene Standard-SKU mit bestaetigter Kapazitaet und freier Quota.": "No approved Standard SKU with verified capacity and available quota.",
  "Modellkatalog/Quota nicht verfuegbar. Foundry-Reader, Cognitive Services Usages Reader und Verbindung pruefen.": "Model catalog/quota unavailable. Check Foundry Reader, Cognitive Services Usages Reader and connectivity.",
  "Nur vorhandene, bereitgestellte Deployments dieses Foundry-Kontos sind erlaubt.": "Only existing, provisioned deployments in this Foundry account are allowed.",
  "Analysemodell nicht gespeichert: Testanfrage mit Structured Outputs fehlgeschlagen. Modell, Berechtigungen und Kontingent pruefen.": "Analysis model not saved: the Structured Outputs test failed. Check the model, permissions and quota.",
  "Modell nicht im freigegebenen Katalog.": "Model is not in the approved catalog.",
  "SKU/Kapazitaet hat sich geaendert. Katalog neu laden und Kosten/Datenzone erneut bestaetigen.": "SKU/capacity changed. Reload the catalog and reconfirm costs and data zone.",
  "Managed-Identity-Token fuer Modellbereitstellung fehlt.": "Managed identity token for model provisioning is missing.",
  "Deploymentname ist bereits anders belegt; kein vorhandenes Modell wird ueberschrieben.": "Deployment name is already in use; no existing model will be overwritten.",
  "Gruppen wurden inzwischen geaendert. Neu laden.": "Groups have changed since loading. Reload.",
  "Parallel gespeicherte Gruppen. Neu laden.": "Groups were saved concurrently. Reload.",
  "Fuer dieses Zertifikat laeuft bereits ein Vorgang. Status neu laden.": "An operation is already running for this certificate. Reload its status.",
  "Nur sichtbare Entra-Sicherheitsgruppen dieses Tenants sind zulaessig.": "Only visible Entra security groups in this tenant are allowed.",
  "Konfiguration fehlt trotz Initialisierung. Code-Signing Requestor, Approver und Auditor gesperrt. Gruppen explizit neu speichern.": "Configuration is missing despite initialization. Code-Signing Requestor, Approver and Auditor access is blocked. Explicitly save the groups again.",
  "Signatureinstellungen sind nicht bestaetigt. Administration pruefen.": "Signing settings are not verified. Check Administration.",
  "Administration ist noch nicht im Azure-Setup aktiviert.": "Administration is not yet enabled in the Azure configuration.",
  "Unkomprimiertes application/json erforderlich.": "Uncompressed application/json is required.",
  "Anmeldung erforderlich.": "Sign-in required.",
  "Gruppenmitgliedschaft nicht verifizierbar.": "Group membership cannot be verified.",
  "Diese Seite ist fuer Ihre aktuelle Rolle nicht freigegeben.": "This page is not authorized for your current role.",
  "Website-Anmeldung erfordert App Service Easy Auth.": "Website sign-in requires App Service Easy Auth.",
  "Rolle Submitter erforderlich.": "Submitter role required.",
  "Rolle Approver erforderlich.": "Approver role required.",
  "Rolle Audit.Reader erforderlich.": "Audit.Reader role required.",
  "Rolle Approver oder Audit.Reader erforderlich.": "Approver or Audit.Reader role required.",
  "Uploadkapazitaet ausgelastet. Datei wurde nicht angenommen.": "Upload capacity is full. The file was not accepted.",
  "Ungueltige Listenabfrage.": "Invalid list query.",
  "Ungueltige Einreichungs-GUID.": "Invalid submission GUID.",
  "Ungueltiger JSON-Anfragekoerper.": "Invalid JSON request body.",
  "Signaturworkflow ist noch nicht aktiviert.": "The signing workflow is not yet enabled.",
  "Signaturworkflow ist noch nicht aktiviert. Isolierten Signaturdienst zuerst bereitstellen und pruefen.": "The signing workflow is not yet enabled. Provision and verify the isolated signing service first.",
  "Signaturdienst fehlgeschlagen. Keine Freigabe eines unbestaetigten Downloads.": "Signing service failed. An unconfirmed download will not be released.",
  "Signierung fehlgeschlagen; kein bestaetigter Download. Signaturdienst und Audit pruefen.": "Signing failed; no confirmed download. Check the signing service and audit.",
  "Cloud-Vorgang nicht verfuegbar; kein bestaetigter Erfolg.": "Cloud operation unavailable; success is not confirmed.",
  "Statische KI-Bewertung, kein Ausfuehrungs- oder Penetrationstest und keine Sicherheitsgarantie.": "Static AI assessment, not an execution or penetration test and not a security guarantee.",
};

// Apply only to application-owned messages, never to user or scanner/AI content.
const scannerMessages: Readonly<Record<string, readonly [string, string]>> = {
  "Scanner-Katalogantwort ungueltig oder Verbindung fehlgeschlagen. Spaeter erneut pruefen.": ["Die Scanner-Katalogantwort ist ungültig oder die Verbindung fehlgeschlagen. Später erneut prüfen.", "The scanner catalog response is invalid or the connection failed. Check again later."],
  "Scanner-Versionsnachweis ist ungueltig. Worker-Update und Metadaten pruefen.": ["Der Scanner-Versionsnachweis ist ungültig. Worker-Update und Metadaten prüfen.", "Scanner version proof is invalid. Check the worker update and metadata."],
  "Web-Updates benoetigen die gesondert einzurichtenden, auf Registry und Analyse-Job begrenzten Azure-Berechtigungen.": [
    "Web-Updates benötigen die gesondert einzurichtenden, auf Registry und Analyse-Job begrenzten Azure-Berechtigungen.",
    "Web updates require separately configured Azure permissions scoped to the registry and analysis job."],
  "Zuerst Web, Signer und Analyse-Worker gemeinsam mit Update-Azure.ps1 aktualisieren. Scanner-Versionsnachweis fehlt.": [
    "Zuerst Web, Signer und Analyse-Worker gemeinsam mit Update-Azure.ps1 aktualisieren. Der Scanner-Versionsnachweis fehlt.",
    "First update the web app, signer and analysis worker together using Update-Azure.ps1. Scanner version proof is missing."],
  "Analyse-Worker ist noch nicht erfolgreich bereitgestellt.": ["Der Analyse-Worker ist noch nicht erfolgreich bereitgestellt.", "The analysis worker has not been provisioned successfully yet."],
  "Build-Anforderung nicht bestaetigt. Azure-Status pruefen; nicht blind erneut starten.": ["Build-Anforderung nicht bestätigt. Azure-Status prüfen; nicht blind erneut starten.", "Build request unconfirmed. Check Azure status; do not retry blindly."],
  "Build-Status nach einer Stunde nicht bestaetigt. Azure-Status pruefen.": ["Build-Status nach einer Stunde nicht bestätigt. Azure-Status prüfen.", "Build status unconfirmed after one hour. Check Azure status."],
  "Image-Build oder Scanner-Pruefung fehlgeschlagen. Bisheriges Image bleibt aktiv.": ["Image-Build oder Scanner-Prüfung fehlgeschlagen. Das bisherige Image bleibt aktiv.", "Image build or scanner verification failed. The previous image remains active."],
  "Worker wurde parallel geaendert. Azure-Status pruefen; kein automatisches Ueberschreiben.": ["Der Worker wurde parallel geändert. Azure-Status prüfen; kein automatisches Überschreiben.", "The worker was changed concurrently. Check Azure status; it will not be overwritten automatically."],
  "Aktivierung fehlgeschlagen. Bisheriges Image wird wiederhergestellt.": ["Die Aktivierung ist fehlgeschlagen. Das bisherige Image wird wiederhergestellt.", "Activation failed. Restoring the previous image."],
  "Aktivierung nicht rechtzeitig bestaetigt. Azure-Status pruefen.": ["Die Aktivierung wurde nicht rechtzeitig bestätigt. Azure-Status prüfen.", "Activation was not confirmed in time. Check Azure status."],
  "Update fehlgeschlagen; bisheriges Image wurde wiederhergestellt.": ["Update fehlgeschlagen; das bisherige Image wurde wiederhergestellt.", "Update failed; the previous image has been restored."],
  "Rollback nicht bestaetigt. Worker im Azure-Portal pruefen.": ["Die Wiederherstellung ist nicht bestätigt. Worker im Azure-Portal prüfen.", "Rollback is unconfirmed. Check the worker in the Azure portal."],
  "Scanner-Update nicht abgeschlossen. Azure-Status und Berechtigungen pruefen; kein bestaetigter Erfolg.": ["Scanner-Update nicht abgeschlossen. Azure-Status und Berechtigungen prüfen; kein bestätigter Erfolg.", "Scanner update did not complete. Check Azure status and permissions; success is unconfirmed."],
  "Vorgang nach ausdruecklicher Azure-Statuspruefung freigegeben; bisheriges Image bleibt aktiv.": ["Der Vorgang wurde nach ausdrücklicher Azure-Statusprüfung freigegeben; das bisherige Image bleibt aktiv.", "The operation was released after an explicit Azure status check; the previous image remains active."],
  "Ein Scanner-Update laeuft bereits oder muss erst geklaert werden.": ["Ein Scanner-Update läuft bereits oder muss erst geklärt werden.", "A scanner update is already running or needs to be resolved first."],
  "Scanner-Version wurde inzwischen geaendert. Status neu laden.": ["Die Scanner-Version wurde inzwischen geändert. Status neu laden.", "The scanner version has changed. Refresh status."],
  "Neueste Scanner-Version hat sich geaendert oder ist nicht neuer. Erneut auf Updates pruefen.": ["Die neueste Scanner-Version hat sich geändert oder ist nicht neuer. Erneut auf Updates prüfen.", "The latest scanner version has changed or is not newer. Check for updates again."],
  "Scanner-Updates sind gerade gesperrt. Status neu laden.": ["Scanner-Updates sind gerade gesperrt. Status neu laden.", "Scanner updates are currently locked. Refresh status."],
  "Bisheriges Image nicht eindeutig aktiv. Vorgang kann nicht freigegeben werden.": ["Das bisherige Image ist nicht eindeutig aktiv. Der Vorgang kann nicht freigegeben werden.", "The previous image is not confirmed active. The operation cannot be released."],
  "Scanner-Versionsnachweis waehrend eines Worker-Rollouts nicht bestaetigt. Check-in spaeter erneut versuchen.": ["Der Scanner-Versionsnachweis ist während des Worker-Rollouts noch nicht bestätigt. Check-in später erneut versuchen.", "Scanner version proof is unconfirmed during the worker rollout. Retry the check-in later."],
};
const workerMessages: Readonly<Record<string, readonly [string, string]>> = {
  "Worker-Verwaltung ist nicht konfiguriert.": ["Worker-Verwaltung ist nicht konfiguriert.", "Worker management is not configured."],
  "Worker-Umstellung laeuft oder muss geklaert werden. Schreibzugriffe sind voruebergehend gesperrt.": ["Die Worker-Umstellung läuft oder muss geklärt werden. Schreibzugriffe sind vorübergehend gesperrt.", "Worker reconfiguration is running or needs attention. Writes are temporarily paused."],
  "Administrationsvorgang ist gerade gesperrt. Bitte erneut versuchen.": ["Ein Administrationsvorgang läuft gerade. Bitte erneut versuchen.", "An administration operation holds the lock. Please try again."],
  "Worker-Konfiguration wurde inzwischen geaendert. Status neu laden.": ["Die Worker-Konfiguration wurde inzwischen geändert. Status neu laden.", "Worker configuration changed. Refresh status."],
  "Eine Worker-Umstellung laeuft bereits.": ["Eine Worker-Umstellung läuft bereits.", "Worker reconfiguration is already running."],
  "Worker-Verwaltung ist nicht vorbereitet.": ["Worker-Verwaltung ist nicht vorbereitet.", "Worker management is not prepared."],
  "Worker-Umstellung nicht rechtzeitig bestaetigt. Azure-Ausfuehrungen und offene Webanfragen pruefen.": ["Worker-Umstellung nicht rechtzeitig bestätigt. Azure-Ausführungen und offene Webanfragen prüfen.", "Worker reconfiguration timed out. Check Azure executions and outstanding web requests."],
  "Worker-Umstellung nicht bestaetigt. Azure-Status und Berechtigungen pruefen; anschliessend erneut speichern.": ["Worker-Umstellung nicht bestätigt. Azure-Status und Berechtigungen prüfen; anschließend erneut speichern.", "Worker reconfiguration is unconfirmed. Check Azure status and permissions, then save again."],
  "Worker-Konfiguration wurde parallel geaendert. Kein automatisches Ueberschreiben.": ["Worker-Konfiguration wurde parallel geändert. Kein automatisches Überschreiben.", "Worker configuration changed concurrently. It will not be overwritten automatically."],
  "Worker-Trigger wurde parallel geaendert. Status pruefen.": ["Worker-Trigger wurde parallel geändert. Status prüfen.", "Worker trigger changed concurrently. Check status."],
  "Worker-Verwaltung erfordert eine dauerhaft verfuegbare Web-App (Always On).": ["Worker-Verwaltung erfordert eine dauerhaft verfügbare Web-App (Always On).", "Worker management requires an always-available web app (Always On)."],
  "Worker-Verwaltung erfordert die festen Queues code-analysis und code-signing. Web-Konfiguration pruefen.": ["Worker-Verwaltung erfordert die festen Queues code-analysis und code-signing. Web-Konfiguration prüfen.", "Worker management requires the fixed code-analysis and code-signing queues. Check web configuration."],
  "Worker-Verwaltungsrechte fehlen. infra/worker-administration.bicep gesondert pruefen und freigeben.": ["Worker-Verwaltungsrechte fehlen. infra/worker-administration.bicep gesondert prüfen und freigeben.", "Worker management permissions are missing. Separately review and approve infra/worker-administration.bicep."],
  "Azure-Worker-Bereitstellung ist noch nicht abgeschlossen.": ["Azure-Worker-Bereitstellung ist noch nicht abgeschlossen.", "Azure worker provisioning has not finished."],
  "Worker-Verwaltung: Ressourcenbesitz ist nicht eindeutig bestaetigt.": ["Worker-Verwaltung: Ressourcenbesitz ist nicht eindeutig bestätigt.", "Worker management: resource ownership is unconfirmed."],
  "Worker-Verwaltung erfordert gemeinsam aktualisierte, unveraenderliche Worker-Images und bestaetigte Identitaeten.": ["Worker-Verwaltung erfordert gemeinsam aktualisierte, unveränderliche Worker-Images und bestätigte Identitäten.", "Worker management requires jointly updated immutable worker images and verified identities."],
  "Worker-Outbox muss privat sein. Storage-Konfiguration pruefen.": ["Die Worker-Outbox muss privat sein. Storage-Konfiguration prüfen.", "The worker outbox must be private. Check storage configuration."],
  "Zuerst das laufende oder unbestaetigte Scanner-Update abschliessen.": ["Zuerst das laufende oder unbestätigte Scanner-Update abschließen.", "Complete or resolve the scanner update first."],
  "Worker-Verwaltung: Azure-Token fehlt.": ["Worker-Verwaltung: Azure-Token fehlt.", "Worker management: Azure token missing."],
  "Worker-Verwaltung: ungueltige Azure-Folgeseite.": ["Worker-Verwaltung: ungültige Azure-Folgeseite.", "Worker management: invalid Azure continuation URL."],
  "Worker-Verwaltung: Azure-Auflistung ist unvollstaendig.": ["Worker-Verwaltung: Azure-Auflistung ist unvollständig.", "Worker management: Azure listing is incomplete."],
  "Worker-Administrationsaudit ist nicht bestaetigt.": ["Worker-Administrationsaudit ist nicht bestätigt.", "Worker administration audit is unconfirmed."],
  "Administrationszustand ist zu gross oder unvollstaendig.": ["Administrationszustand ist zu groß oder unvollständig.", "Administration state is too large or incomplete."],
};
export function translateServiceMessage(message: string, language: Language = browserLanguage()): string {
  const worker = workerMessages[message];
  if (worker) return worker[language === "en" ? 1 : 0];
  const workerHttp = /^Worker-Verwaltung: Azure-Anforderung fehlgeschlagen \(HTTP (\d{3})\)\. Berechtigungen und Azure-Status pruefen\.$/.exec(message);
  if (workerHttp) return createTranslator(language)(
    `Worker-Verwaltung: Azure-Anforderung fehlgeschlagen (HTTP ${workerHttp[1]}). Berechtigungen und Azure-Status prüfen.`,
    `Worker management: Azure request failed (HTTP ${workerHttp[1]}). Check permissions and Azure status.`);
  const scanner = scannerMessages[message];
  if (scanner) return scanner[language === "en" ? 1 : 0];
  return language === "en" && Object.hasOwn(serviceMessages, message) ? serviceMessages[message]! : message;
}
