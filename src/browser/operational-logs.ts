import { browserLanguage, browserLocale, createTranslator, translate as t, translateServiceMessage, type Language } from "../i18n.js";
import { operationalDescriptions, operationalQuerySchema, operationalViewSchema, type OperationalEvent } from "../operational-models.js";

export function operationalDetails(event: OperationalEvent, language: Language): string {
  const t = createTranslator(language);
  const stages: Record<NonNullable<OperationalEvent["stage"]>, string> = {
    staticAnalysis: t("Statische Analyse", "Static analysis"), secretScan: t("Secret-Scan", "Secret scan"),
    securityAssessment: t("KI-Sicherheitsbewertung", "AI security assessment"), signing: t("Signierung", "Signing"),
    email: t("Benachrichtigungen", "Notifications"), "email-test": t("E-Mail-Tests", "Email tests"),
    submission: "Check-in", approval: t("Freigabe", "Approval"), certificateSelection: t("Zertifikatauswahl und Signaturauftrag", "Certificate selection and signing intent"),
    sourceVerification: t("Original und Hash prüfen", "Original and hash verification"),
    signatureCreation: t("Signatur erzeugen", "Signature creation"), signatureVerification: t("Signatur prüfen", "Signature verification"),
    artifactStorage: t("Artefakt speichern und zurücklesen", "Artifact storage and read-back"),
    signingAudit: t("Ergebnis und Abschlussaudit bestätigen", "Result and completion-audit confirmation"),
    emailPreparation: t("Empfänger und Nachricht vorbereiten", "Recipient and message preparation"),
    emailDispatch: t("E-Mail an Transport übergeben", "Email dispatch to transport"),
    emailReceipt: t("E-Mail-Beleg speichern", "Email receipt persistence"),
    queued: t("Eingereiht", "Queued"), starting: t("Start", "Starting"), building: "Build",
    activating: t("Aktivierung", "Activation"), rollingBack: t("Wiederherstellung", "Rollback"),
    completed: t("Abgeschlossen", "Completed"), failed: t("Fehlgeschlagen", "Failed"),
    unconfirmed: t("Unbestätigt", "Unconfirmed"), verified: t("Geprüft", "Verified"), resolved: t("Geklärt", "Resolved"),
  };
  const failures: Record<NonNullable<OperationalEvent["failure"]>, string> = {
    validation: t("Validierung", "Validation"), authentication: t("Anmeldung", "Authentication"),
    authorization: t("Berechtigung", "Authorization"), "not-found": t("Ressource fehlt", "Not found"),
    throttled: t("Drosselung", "Throttling"), timeout: t("Zeitüberschreitung", "Timeout"),
    dependency: t("Abhängigkeit", "Dependency"), certificate: t("Zertifikat", "Certificate"),
    uncertain: t("Unklarer Ausgang", "Uncertain outcome"), unknown: t("Nicht klassifiziert", "Unclassified"),
  };
  return [
    `${t("Ereignis", "Event")}: ${event.code}`,
    event.stage && `${t("Phase", "Stage")}: ${stages[event.stage]}`,
    event.scanner && `${event.scanner}${event.version ? ` ${event.version}` : ""}`,
    event.durationMs !== undefined && `${t("Dauer", "Duration")}: ${event.durationMs} ms`,
    event.itemCount !== undefined && `${t("Einträge geprüft", "Entries inspected")}: ${event.itemCount}`,
    event.failureCount !== undefined && `${t("Fehler", "Failures")}: ${event.failureCount}`,
    event.findingCount !== undefined && `${t("Befunde", "Findings")}: ${event.findingCount}`,
    event.approvalMode && `${t("Freigabe", "Approval")}: ${event.approvalMode === "AUTOMATIC" ? t("automatisch", "automatic") : t("manuell", "manual")}`,
    event.decision && `${t("Entscheidung", "Decision")}: ${event.decision === "APPROVE" ? t("freigegeben", "approved") : t("abgelehnt", "denied")}`,
    event.signatureFormat && `${t("Signaturformat", "Signature format")}: ${event.signatureFormat}`,
    event.timestampStatus && `${t("Zeitstempel", "Timestamp")}: ${event.timestampStatus === "GRANTED" ? t("bestätigt", "granted") : t("fehlgeschlagen", "failed")}`,
    event.notification && `${t("Nachricht", "Notification")}: ${({
      approval: t("Freigabeanfrage", "Approval request"), signed: t("Signiert", "Signed"),
      denied: t("Abgelehnt", "Denied"), test: "Test",
    })[event.notification]}`,
    event.emailProvider && `${t("Transport", "Transport")}: ${event.emailProvider}`,
    event.attempt !== undefined && `${t("Versuch", "Attempt")}: ${event.attempt}`,
    event.retryAfterSeconds !== undefined && `${t("Wiederholung frühestens nach", "Retry no earlier than")}: ${event.retryAfterSeconds} s`,
    event.failure && `${t("Fehlerklasse", "Failure category")}: ${failures[event.failure]}`,
    event.failureCode && `${t("Fehlercode", "Failure code")}: ${event.failureCode}`,
    event.httpStatus !== undefined && `HTTP ${event.httpStatus}`,
    event.transportStatus !== undefined && `${t("Transportstatus", "Transport status")}: ${event.transportStatus}`,
    event.runId && `Build: ${event.runId}`, event.requestId && `Request-ID: ${event.requestId}`,
    event.executionId && `${t("Lauf-ID", "Execution ID")}: ${event.executionId}`,
    event.correlationId && `${t("Vorgang", "Operation")}: ${event.correlationId}`,
  ].filter(value => typeof value === "string").join(" · ");
}

export function attachOperationalLogs(call: (path: string, options?: RequestInit, display?: boolean) => Promise<unknown>) {
  function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
    const node = document.getElementById(id);
    if (!(node instanceof type)) throw new Error(t(`Protokollelement fehlt: ${id}`, `Log element missing: ${id}`));
    return node;
  }
  const hours = element("admin-logs-hours", HTMLSelectElement);
  const component = element("admin-logs-component", HTMLSelectElement);
  const severity = element("admin-logs-severity", HTMLSelectElement);
  const correlation = element("admin-logs-correlation", HTMLInputElement);
  const refresh = element("admin-logs-refresh", HTMLButtonElement);
  const message = element("admin-logs-message", HTMLParagraphElement);
  const rows = element("admin-logs-rows", HTMLTableSectionElement);
  let authorized = false, enabled = false, loading = false, generation = 0;
  let controller: AbortController | undefined;
  function render() {
    for (const control of [hours, component, severity, correlation, refresh]) control.disabled = !authorized || !enabled || loading;
  }
  async function load() {
    if (!authorized || loading) return;
    const filter = operationalQuerySchema.safeParse({
      hours: hours.value, component: component.value, severity: severity.value,
      ...(correlation.value.trim() ? { correlationId: correlation.value.trim() } : {}),
    });
    if (!filter.success) { message.textContent = t("Bitte gültige Filter und bei Bedarf eine Vorgangs-GUID eingeben.", "Enter valid filters and, optionally, an operation UUID."); return; }
    const stamp = generation;
    controller = new AbortController();
    loading = true; rows.replaceChildren(); render();
    message.textContent = t("Betriebsprotokoll wird geladen …", "Loading operational logs …");
    try {
      const parameters = new URLSearchParams({ hours: filter.data.hours, component: filter.data.component, severity: filter.data.severity });
      if (filter.data.correlationId) parameters.set("correlationId", filter.data.correlationId);
      const view = operationalViewSchema.parse(await call(`/api/admin/operational-logs?${parameters}`,
        { signal: controller.signal }, false));
      if (!authorized || stamp !== generation) return;
      if (!view.configured) {
        message.textContent = t("Betriebsprotokoll ist noch nicht eingerichtet. Log-Analytics-Workspace und Log-Weiterleitung im Azure-Setup konfigurieren.",
          "Operational logging is not configured yet. Configure a Log Analytics workspace and log forwarding in Azure setup.");
        return;
      }
      const fragment = document.createDocumentFragment();
      const components = { web: "Web", analysis: t("Analyse", "Analysis"), signer: t("Signaturdienst", "Signer"), scanners: t("Scanner-Updates", "Scanner updates") };
      const severities = { info: t("Information", "Information"), warning: t("Warnung", "Warning"), error: t("Fehler", "Error") };
      for (const event of view.entries) {
        const row = document.createElement("tr");
        const description = operationalDescriptions[event.code][browserLanguage()];
        const details = operationalDetails(event, browserLanguage());
        for (const value of [new Date(event.occurredAt).toLocaleString(browserLocale()), components[event.component], severities[event.severity], description, details]) {
          const cell = document.createElement("td"); cell.textContent = value; row.append(cell);
        }
        fragment.append(row);
      }
      rows.replaceChildren(fragment);
      message.textContent = `${view.entries.length ? t(`${view.entries.length} Einträge.`, `${view.entries.length} entries.`)
        : t("Keine Einträge für diese Filter. Neue Logs können einige Minuten benötigen.", "No entries for these filters. New logs can take a few minutes to appear.")} ${
        view.truncated ? t("Nur die neuesten 200 Einträge werden angezeigt. Filter eingrenzen.", "Only the latest 200 entries are shown. Narrow the filters.") : ""} ${
        t("Abgerufen", "Retrieved")}: ${new Date(view.checkedAt).toLocaleString(browserLocale())}`;
    } catch (error) {
      if (authorized && stamp === generation) message.textContent = error instanceof Error ? translateServiceMessage(error.message)
        : t("Betriebsprotokoll konnte nicht geladen werden.", "Operational logs could not be loaded.");
    } finally {
      if (stamp === generation) { loading = false; controller = undefined; render(); }
    }
  }
  const reload = () => { if (!refresh.disabled) void load(); };
  refresh.onclick = reload;
  for (const control of [hours, component, severity, correlation]) control.onchange = reload;
  return {
    load,
    setEnabled(value: boolean) { enabled = value; render(); },
    setAuthorized(value: boolean) {
      if (authorized === value) return;
      authorized = value; generation++; controller?.abort(); controller = undefined; loading = false;
      rows.replaceChildren(); message.textContent = ""; correlation.value = "";
      hours.value = "24"; component.value = severity.value = "all"; render();
    },
  };
}
