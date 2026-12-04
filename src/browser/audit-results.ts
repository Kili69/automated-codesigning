import { securityRiskSchema } from "../risk-levels.js";
import { timestampOutcomeSchema, timestampSummary } from "../release-models.js";
import { translate as t, browserLocale, browserLanguage, translateServiceMessage } from "../i18n.js";

type Field = [label: string, value: string];
interface ResultTable { caption: string; headings: string[]; rows: string[][] }
interface ResultCard { id: string; title: string; state: string; message: string; fields: Field[]; tables: ResultTable[] }
interface ViewOptions { groupPssaByLine?: boolean }
type PssaRow = [rule: string, severity: string, line: string, column: string, suppressed: string, message: string];
const invalid = () => new Error(t("Ungueltige Analysenachweise vom Server.", "Invalid analysis evidence from the server."));
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw invalid();
  return value;
}
function text(value: unknown): string {
  if (typeof value !== "string") throw invalid();
  return value;
}
function array(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw invalid();
  return value;
}
function position(value: unknown): string {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw invalid();
  return String(value);
}
export function riskLabel(value: string): string {
  const labels: Record<string, string> = {
    "Kein Sicherheitsrisiko erkannt": t("Kein Sicherheitsrisiko erkannt", "No security risk detected"),
    "Geringes Sicherheitsrisiko erkannt": t("Geringes Sicherheitsrisiko erkannt", "Low security risk detected"),
    "Mittleres Sicherheitsrisiko erkannt": t("Mittleres Sicherheitsrisiko erkannt", "Medium security risk detected"),
    "Hohes Sicherheitsrisiko erkannt": t("Hohes Sicherheitsrisiko erkannt", "High security risk detected"),
  };
  return Object.hasOwn(labels, value) ? labels[value]! : value;
}
function risk(value: unknown): string {
  const parsed = securityRiskSchema.safeParse(value);
  if (!parsed.success) throw invalid();
  return riskLabel(parsed.data);
}
function submittedAt(value: unknown): string {
  const parsed = text(value);
  const date = new Date(parsed);
  if (!Number.isFinite(date.getTime())) throw invalid();
  return `${date.toLocaleString(browserLocale(), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })} UTC`;
}
function stageStates(): Record<string, string> {
  return {
    PENDING: t("Vorgemerkt", "Queued"), RUNNING: t("Wird analysiert", "Analysis in progress"), COMPLETED: t("Abgeschlossen", "Completed"),
    FAILED: t("Analyse fehlgeschlagen", "Analysis failed"), UNCERTAIN: t("Nicht bestaetigt", "Unconfirmed"),
  };
}

function groupPssaRows(rows: PssaRow[]): string[][] {
  const lines = new Map<string, Map<string, { details: [string, string, string, string]; columns: Set<string> }>>();
  for (const [rule, severity, line, column, suppressed, message] of rows) {
    const groups = lines.get(line) ?? new Map<string, { details: [string, string, string, string]; columns: Set<string> }>();
    lines.set(line, groups);
    const key = JSON.stringify([rule, severity, suppressed, message]);
    const group = groups.get(key) ?? { details: [rule, severity, suppressed, message], columns: new Set<string>() };
    group.columns.add(column);
    groups.set(key, group);
  }
  return Array.from(lines, ([line, groups]) => [line === "0" ? t("Nicht angegeben", "Not specified") : line,
    Array.from(groups.values(), ({ details: [rule, severity, suppressed, message], columns }) =>
      t(`Regel: ${rule}\nSchweregrad: ${severity}\nSpalte: ${Array.from(columns).join(", ")}\nUnterdrueckt: ${suppressed}\nMeldung: ${message}`,
        `Rule: ${rule}\nSeverity: ${severity}\nColumn: ${Array.from(columns).join(", ")}\nSuppressed: ${suppressed}\nMessage: ${message}`)
    ).join("\n\n")]);
}

function card(key: string, title: string, engine: string, value: unknown, manifestMissing: boolean, options: ViewOptions): ResultCard {
  const result: ResultCard = { id: key, title, state: "NOT_REQUESTED",
    message: t("Fuer diese Einreichung nicht angefordert.", "Not requested for this submission."), fields: [], tables: [] };
  if (value === undefined) {
    if (manifestMissing) {
      result.state = "UNCERTAIN";
      result.message = t("Manifest fehlt; Analyseauftrag nicht verifizierbar. Audit lesen.", "Manifest missing; analysis request cannot be verified. Read the audit.");
    }
    return result;
  }
  const stage = record(value);
  const state = text(stage.state);
  const states = stageStates();
  if (!Object.hasOwn(states, state)) throw invalid();
  result.state = state;
  result.message = text(states[state]);
  if (state === "UNCERTAIN") {
    result.message = t("Nachweise fehlen oder wurden veraendert. Keine bestaetigten Ergebnisse; Audit und Rohdaten pruefen.", "Evidence is missing or has changed. No confirmed results; check the audit and raw data.");
    return result;
  }
  if (state === "PENDING" || state === "RUNNING") return result;
  const report = record(stage.report);
  if (report.engine !== engine || report.status !== state) throw invalid();
  result.fields = [
    [t("Version / Promptversion", "Version / prompt version"), text(report.engineVersion)],
    [t("Beginn", "Start"), text(report.startedAt)], [t("Ende", "End"), text(report.finishedAt)],
    [t("Worker-Identitaet", "Worker identity"), text(report.workerPrincipalId)],
  ];
  if (state === "FAILED") {
    result.fields.push([t("Fehler", "Error"), translateServiceMessage(text(report.error))]);
    return result;
  }
  if (key === "staticAnalysis") {
    const scan = record(report.result);
    if (engine === "PSScriptAnalyzer") result.fields.push([t("PowerShell-Version", "PowerShell version"), text(scan.powerShellVersion)]);
    const findings = array(scan.findings);
    result.fields.push([t("Befunde", "Findings"), String(findings.length)]);
    const rows = findings.map((value): PssaRow => {
        const finding = record(value);
        if (typeof finding.suppressed !== "boolean") throw invalid();
        return [text(finding.ruleName), text(finding.severity), position(finding.line), position(finding.column),
          finding.suppressed ? t("Ja", "Yes") : t("Nein", "No"), text(finding.message)];
      });
    result.tables.push({ caption: t(`${engine}-Befunde`, `${engine} findings`),
      headings: options.groupPssaByLine ? [t("Zeile", "Line"), t("Befunde", "Findings")] : [t("Regel", "Rule"), t("Schweregrad", "Severity"), t("Zeile", "Line"), t("Spalte", "Column"), t("Unterdrueckt", "Suppressed"), t("Meldung", "Message")],
      rows: options.groupPssaByLine ? groupPssaRows(rows) : rows });
  } else if (key === "secretScan") {
    const findings = array(record(report.result).findings);
    result.fields.push([t("Befunde", "Findings"), String(findings.length)]);
    result.tables.push({ caption: t("Gitleaks-Befunde (ohne Secret-Werte)", "Gitleaks findings (without secret values)"),
      headings: [t("Regel", "Rule"), t("Startzeile", "Start line"), t("Endzeile", "End line"), t("Startspalte", "Start column"), t("Endspalte", "End column")],
      rows: findings.map(value => {
        const finding = record(value);
        return [text(finding.ruleId), position(finding.startLine), position(finding.endLine),
          position(finding.startColumn), position(finding.endColumn)];
      }) });
  } else {
    const assessment = record(report.assessment);
    const scanners = record(assessment.scannerConsiderations);
    const staticScanner = Object.hasOwn(scanners, "Semgrep") ? "Semgrep" : "PSScriptAnalyzer";
    const missing = array(report.missingScanners).map(text);
    result.fields.push([t("Risikostufe", "Risk level"), risk(assessment.risk)], [t("Codebeschreibung", "Code description"), text(assessment.codeDescription)],
      [t("Begruendung", "Reasoning"), text(assessment.reasoning)], [t(`Einordnung ${staticScanner}`, `${staticScanner} considerations`), text(scanners[staticScanner])],
      [t("Einordnung Gitleaks", "Gitleaks considerations"), text(scanners.Gitleaks)], [t("Fehlgeschlagene Scanner", "Failed scanners"), missing.length ? missing.join(", ") : t("Keine", "None")],
      ["Deployment", text(report.deployment)], [t("Modell", "Model"), text(report.model)], [t("Hinweis", "Notice"), translateServiceMessage(text(report.disclaimer))]);
    const inputs = record(report.inputs);
    if (report.coverage !== undefined) {
      const coverage = record(report.coverage);
      result.fields.push([t("Vollstaendig analysierte Abschnitte", "Fully analysed sections"), String(array(coverage.chunks).length)],
        [t("Analysierte Zeichen (UTF-8 dekodiert, Zeilenenden normalisiert, Secrets redigiert)", "Analysed characters (UTF-8 decoded, line endings normalised, secrets redacted)"), position(coverage.sourceCharacters)]);
    }
    for (const scanner of [staticScanner, "Gitleaks"]) {
      const input = record(inputs[scanner]);
      result.fields.push([t(`${scanner} Eingabebericht`, `${scanner} input report`), text(input.reportBlobName)], [t(`${scanner} Bericht-SHA-256`, `${scanner} report SHA-256`), text(input.reportSha256)]);
    }
    const findings = array(assessment.findings);
    result.fields.push([t("Befunde", "Findings"), String(findings.length)]);
    result.tables.push({ caption: t("KI-Sicherheitsbefunde", "AI security findings"),
      headings: [t("Risikostufe", "Risk level"), t("Zeile", "Line"), t("Codefundstelle", "Code excerpt"), t("Erklaerung", "Explanation"), t("Empfehlung", "Recommendation")],
      rows: findings.map(value => {
        const finding = record(value);
        return [risk(finding.risk), position(finding.line), text(finding.codeExcerpt),
          text(finding.explanation), text(finding.recommendation)];
      }) });
  }
  return result;
}

export function auditAnalysisView(data: unknown, options: ViewOptions = {}): { fields: Field[]; cards: ResultCard[] } {
  const submission = record(data);
  const manifest = submission.manifest === undefined ? undefined : record(submission.manifest);
  const fields: Field[] = [["Audit-GUID", text(manifest?.id ?? submission.submissionId)], [t("Speicherstatus", "Storage status"), text(submission.status)]];
  if (manifest) {
    const submitter = manifest.submitter === undefined ? undefined : record(manifest.submitter);
    fields.push([t("Datei", "File"), text(manifest.filename)],
      [t("Eingereicht von", "Submitted by"), typeof submitter?.displayName === "string" && submitter.displayName.trim()
        ? submitter.displayName : t("Name nicht verfügbar", "Name unavailable")],
      [t("Eingereicht am", "Submitted at"), submittedAt(manifest.submittedAt)],
      ["SHA-256 Original", text(manifest.sha256)]);
    if (manifest.checkIn !== undefined) {
      const binding = record(manifest.checkIn).certificate;
      fields.push([t("Signaturzertifikat", "Signing certificate"), binding === undefined ? t("Standard: Zertifikat mit der laengsten Laufzeit", "Default: certificate with the longest validity")
        : t(`${text(record(binding).certificateName)} (Zuordnung der Requestor-Gruppe)`, `${text(record(binding).certificateName)} (requestor group assignment)`)]);
    }
  }
  if (submission.securityRating !== undefined) {
    const rating = record(submission.securityRating);
    fields.push([t("Sicherheitsbewertung", "Security assessment"), rating.state === "COMPLETED" ? risk(rating.risk) : text(rating.state)]);
  }
  const ai = submission.securityAssessment === undefined ? undefined : record(submission.securityAssessment);
  if (ai?.state === "COMPLETED") {
    const assessment = record(record(ai.report).assessment);
    fields.push([t("KI-Zusammenfassung", "AI summary"), `${text(assessment.codeDescription)}\n\n${text(assessment.reasoning)}`]);
  }
  if (submission.release !== undefined) {
    const release = record(submission.release);
    if (release.decision === undefined) fields.push(["Approval", t("Ausstehend", "Pending")]);
    else if (release.state === "UNCERTAIN") fields.push(["Approval", t("Nicht bestaetigt; Audit pruefen", "Unconfirmed; check the audit")]);
    else {
      const decision = text(release.decision);
      const mode = text(release.mode);
      if (!["APPROVE", "DENY"].includes(decision) || !["AUTOMATIC", "MANUAL"].includes(mode)) throw invalid();
      fields.push(["Approval", mode === "AUTOMATIC" ? t("automatische Approval erfolgt", "automatically approved") : decision === "APPROVE" ? "Approved" : "Denied"]);
      if (mode === "MANUAL") fields.push(["Approver", release.approverName === undefined ? t("Name nicht gespeichert", "Name not stored") : text(release.approverName)]);
      fields.push([t("Bemerkung zum Approval", "Approval comment"), text(release.comment)]);
      if (release.state === "FAILED" && typeof release.message === "string") fields.push([t("Signierung", "Signing"), translateServiceMessage(release.message)]);
      if (release.timestamp !== undefined) {
        const stamp = timestampOutcomeSchema.safeParse(release.timestamp);
        if (!stamp.success) throw invalid();
        fields.push([t("Zeitstempel", "Timestamp"), timestampSummary(stamp.data, browserLanguage())!]);
      }
    }
  }
  const staticScanner = manifest?.staticAnalysis === "Semgrep" ? "Semgrep" : "PSScriptAnalyzer";
  return { fields, cards: [
    card("staticAnalysis", staticScanner, staticScanner, submission.staticAnalysis, !manifest, options),
    card("secretScan", t("Gitleaks Secret-Scan", "Gitleaks secret scan"), "Gitleaks", submission.secretScan, !manifest, options),
    card("securityAssessment", t("KI-Sicherheitsbewertung", "AI security assessment"), "AzureAIFoundry", submission.securityAssessment, !manifest, options),
  ] };
}

export function renderAuditAnalysis(container: HTMLElement, data: unknown, options: ViewOptions = {}): void {
  const view = auditAnalysisView(data, options);
  const fragment = document.createDocumentFragment();
  function node<K extends keyof HTMLElementTagNameMap>(tag: K, content: string): HTMLElementTagNameMap[K] {
    const element = document.createElement(tag);
    element.textContent = content;
    return element;
  }
  function fields(values: Field[]): HTMLDListElement {
    const list = document.createElement("dl");
    list.className = "result-fields";
    for (const [label, value] of values) {
      const item = document.createElement("div");
      if (value.length > 70 || value.includes("\n")) item.className = "wide";
      item.append(node("dt", label), node("dd", value));
      list.append(item);
    }
    return list;
  }
  fragment.append(node("h2", t("Analyseergebnisse", "Analysis results")));
  if (container.id === "approval-results") {
    const grouped = document.createElement("dl");
    grouped.className = "approval-submission-summary";
    for (const [label, value] of view.fields) {
      const group = document.createElement("div");
      if (value.length > 70 || value.includes("\n")) group.className = "wide";
      group.append(node("dt", label), node("dd", value));
      grouped.append(group);
    }
    fragment.append(grouped);
  } else {
    fragment.append(fields(view.fields));
  }
  // The approver page keeps detailed scanner evidence collapsed for a compact overview.
  const collapsible = container.id === "approval-results";
  for (const result of view.cards) {
    const section = document.createElement(collapsible ? "details" : "section");
    section.className = "analysis-card";
    section.dataset.analysis = result.id;
    section.dataset.state = result.state;
    if (collapsible) {
      const summary = document.createElement("summary");
      const count = result.fields.find(([label]) => label === t("Befunde", "Findings"))?.[1];
      const title = node("span", result.title);
      title.className = "analysis-card-title";
      const status = node("span", count === undefined ? result.message : `${result.message} · ${count === "1" ? t("1 Befund", "1 finding") : t(`${count} Befunde`, `${count} findings`)}`);
      status.className = "analysis-card-status";
      summary.append(title, status);
      section.append(summary, fields(result.fields));
    } else {
      section.append(node("h3", result.title), node("p", result.message), fields(result.fields));
    }
    for (const value of result.tables) {
      if (!value.rows.length) { section.append(node("p", t("Keine Befunde gemeldet. Dies ist keine Sicherheitsgarantie.", "No findings reported. This is not a security guarantee."))); continue; }
      const wrapper = document.createElement("div");
      wrapper.className = "history-table";
      wrapper.tabIndex = 0;
      wrapper.setAttribute("role", "region");
      wrapper.setAttribute("aria-label", value.caption);
      const table = document.createElement("table");
      table.append(node("caption", value.caption));
      const head = document.createElement("thead");
      const headings = document.createElement("tr");
      for (const heading of value.headings) {
        const cell = node("th", heading);
        cell.scope = "col";
        headings.append(cell);
      }
      head.append(headings);
      const body = document.createElement("tbody");
      for (const row of value.rows) {
        const element = document.createElement("tr");
        for (const cell of row) element.append(node("td", cell));
        body.append(element);
      }
      table.append(head, body);
      wrapper.append(table);
      section.append(wrapper);
    }
    fragment.append(section);
  }
  fragment.append(node("p", t("Abgeschlossen bedeutet durchgelaufene Analyse, keine automatische Freigabe. Audit ist ohne gesperrte WORM-Policy nicht revisionssicher.", "Completed means the analysis has run, not automatic approval. The audit is not tamper-proof without a locked WORM policy.")));
  container.replaceChildren(fragment);
  container.hidden = false;
}
