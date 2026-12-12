/*!
 * Pilot browser entry point: src/browser/pilot.ts -> dist/public/pilot.js.
 * Edit the TypeScript source and run npm run build; the bundle also contains
 * shared UI modules and dependencies, which should not be edited by hand.
 *
 * This client coordinates check-in, status, audit, approvals and administration.
 * It never analyzes or signs uploaded code. The backend owns authorization,
 * durable workflow state, scanner execution and signature evidence.
 * English maintenance notes below are retained in the generated bundle.
 */
import { rolePages } from "../navigation.js";
import { checkInStages, isCheckInListItem, checkInListItemFromManifest, type CheckInStepState, type CheckInListItem } from "../check-in.js";
import { securityRiskLevels } from "../risk-levels.js";
import { renderAuditAnalysis, riskLabel } from "./audit-results.js";
import { attachAdministration } from "./administration.js";
import { attachApprovals } from "./approvals.js";
import { attachTabs } from "./tabs.js";
import { releaseViewSchema, timestampSummary } from "../release-models.js";
import { MAX_FILE_BYTES } from "../models.js";
import { translate as t, browserLocale, browserLanguage, translateServiceMessage } from "../i18n.js";

/*!
 * DOM contract: element() requires a correctly typed server-rendered control.
 * optionalElement() permits controls absent from the current role-specific
 * page, but still rejects an existing element with the wrong type.
 */
function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
  const result = document.getElementById(id);
  if (!(result instanceof type)) throw new Error(t(`UI-Element fehlt: ${id}`, `UI element missing: ${id}`));
  return result;
}
function optionalElement<T extends HTMLElement>(id: string, type: { new(): T }): T | undefined {
  return document.getElementById(id) === null ? undefined : element(id, type);
}
const output = element("output", HTMLPreElement);
const submit = optionalElement("submit", HTMLButtonElement);
const status = optionalElement("status", HTMLButtonElement);
const audit = optionalElement("audit", HTMLButtonElement);
const guid = optionalElement("guid", HTMLInputElement);
const file = optionalElement("file", HTMLInputElement);
const filePath = optionalElement("file-path", HTMLParagraphElement);
const requestor = optionalElement("requestor", HTMLInputElement);
const description = optionalElement("description", HTMLTextAreaElement);
const department = optionalElement("department", HTMLInputElement);
const refreshHistory = optionalElement("refresh-history", HTMLButtonElement);
const moreHistory = optionalElement("more-history", HTMLButtonElement);
const checkInSelection = optionalElement("check-in-selection", HTMLSelectElement);
const submissionDescription = optionalElement("submission-description", HTMLTextAreaElement);
const submissionDepartment = optionalElement("submission-department", HTMLInputElement);
const historyMessage = optionalElement("history-message", HTMLParagraphElement);
const assessmentSummary = optionalElement("assessment-summary", HTMLElement);
const auditorResults = optionalElement("auditor-results", HTMLElement);
const uploadMessage = optionalElement("upload-message", HTMLParagraphElement);
const statusMessage = optionalElement("status-message", HTMLParagraphElement);

function setStatusMessage(text: string): void {
  if (!statusMessage) return;
  statusMessage.textContent = text;
  statusMessage.hidden = !text;
}

function updateSelectedFilePath(): void {
  const selected = file?.files?.[0];
  if (!filePath) return;
  filePath.textContent = selected
    ? t(`Ausgewaehlte Datei: ${selected.webkitRelativePath || selected.name}. Der Browser gibt den vollstaendigen lokalen Pfad nicht frei.`,
      `Selected file: ${selected.webkitRelativePath || selected.name}. The browser does not disclose the full local path.`)
    : "";
  filePath.hidden = !selected;
}

file?.addEventListener("change", updateSelectedFilePath);

function disableDownload(): void {
  for (const id of ["signed-download", "original-download"]) {
    const download = optionalElement(id, HTMLAnchorElement);
    if (!download) continue;
    download.removeAttribute("href");
    download.setAttribute("aria-disabled", "true");
    download.tabIndex = -1;
    if (id === "original-download") download.hidden = true;
    else download.textContent = "Download";
  }
}

/*!
 * showAssessment(): revoke old download links before inspecting new evidence.
 * A link is enabled only for the selected check-in with a validated SIGNED
 * release and downloadAvailable=true. Detached signatures have two downloads.
 * These UI checks do not replace the backend's authorization/integrity checks.
 * User, scanner and AI text is rendered as text, never executable HTML.
 */
function showAssessment(data: unknown): void {
  if (assessmentSummary) assessmentSummary.hidden = true;
  const download = optionalElement("signed-download", HTMLAnchorElement);
  const downloadMessage = optionalElement("download-message", HTMLParagraphElement);
  disableDownload();
  if (downloadMessage) downloadMessage.textContent = "waiting for signature";
  if (typeof data === "object" && data !== null && "release" in data) {
    const release = releaseViewSchema.parse(data.release);
    if (release.downloadAvailable) {
      if (release.state !== "SIGNED" || !("manifest" in data) || typeof data.manifest !== "object" || data.manifest === null
        || !("id" in data.manifest) || typeof data.manifest.id !== "string" || data.manifest.id !== guid?.value.trim()) {
        throw new Error(t("Download passt nicht zum signierten, ausgewaehlten Check-in.", "Download does not match the selected signed check-in."));
      }
      const detached = release.signatureFormat === "DETACHED";
      if (download) {
        download.href = `/api/submissions/${encodeURIComponent(data.manifest.id)}/signed`;
        download.textContent = detached ? t("Signatur herunterladen", "Download signature") : "Download";
        download.setAttribute("aria-disabled", "false");
        download.tabIndex = 0;
      }
      const original = optionalElement("original-download", HTMLAnchorElement);
      if (original && detached) {
        original.href = `/api/submissions/${encodeURIComponent(data.manifest.id)}/original`;
        original.hidden = false;
        original.setAttribute("aria-disabled", "false");
        original.tabIndex = 0;
      }
      if (downloadMessage) {
        const stamp = timestampSummary(release.timestamp, browserLanguage());
        downloadMessage.textContent = `${detached ? t("Separate Signatur und Originaldatei sind verfuegbar.", "Separate signature and original file are available.") : t("Signiertes Skript ist verfuegbar.", "Signed script is available.")}${stamp ? ` ${stamp}` : ""}`;
        if (release.timestamp?.status === "FAILED") downloadMessage.dataset.kind = "warning"; else delete downloadMessage.dataset.kind;
      }
    } else if (downloadMessage) {
      delete downloadMessage.dataset.kind;
      downloadMessage.textContent = release.message !== undefined ? translateServiceMessage(release.message) : (release.state === "SIGNED"
        ? t("Signiertes Skript ist fuer diesen Benutzer nicht zum Download freigegeben.", "Signed script is not available for download by this user.")
        : release.state === "DENIED" ? t("Signierung abgelehnt.", "Signing denied.")
        : release.state === "FAILED" ? t("Signierung fehlgeschlagen; Status und Audit pruefen.", "Signing failed; check the status and audit.")
        : release.state === "UNCERTAIN" ? t("Kein bestaetigter Download; Status erneut pruefen.", "No confirmed download; check the status again.")
        : "waiting for signature");
    }
  }
  if (!assessmentSummary || typeof data !== "object" || data === null || !("securityAssessment" in data)) return;
  const stage = data.securityAssessment;
  if (typeof stage !== "object" || stage === null || !("state" in stage) || stage.state !== "COMPLETED"
    || !("report" in stage) || typeof stage.report !== "object" || stage.report === null
    || !("assessment" in stage.report) || typeof stage.report.assessment !== "object" || stage.report.assessment === null) return;
  const assessment = stage.report.assessment;
  if (!("risk" in assessment) || !securityRiskLevels.some(risk => risk === assessment.risk)
    || !("codeDescription" in assessment) || typeof assessment.codeDescription !== "string"
    || !("reasoning" in assessment) || typeof assessment.reasoning !== "string") throw new Error(t("Ungueltige KI-Bewertung vom Server.", "Invalid AI assessment from the server."));
  const rating = "securityRating" in data && typeof data.securityRating === "object" && data.securityRating !== null
    && "state" in data.securityRating && data.securityRating.state === "COMPLETED"
    && "risk" in data.securityRating
    ? data.securityRating.risk : undefined;
  element("assessment-risk", HTMLParagraphElement).textContent =
    t(`Sicherheitsbewertung: ${securityRiskLevels.some(risk => risk === rating) ? riskLabel(String(rating)) : "noch nicht bestaetigt"} (KI: ${riskLabel(String(assessment.risk))})`,
      `Security assessment: ${securityRiskLevels.some(risk => risk === rating) ? riskLabel(String(rating)) : "not yet confirmed"} (AI: ${riskLabel(String(assessment.risk))})`);
  element("assessment-description", HTMLParagraphElement).textContent = assessment.codeDescription;
  element("assessment-reasoning", HTMLParagraphElement).textContent = assessment.reasoning;
  assessmentSummary.hidden = false;
}

function updateWorkflow(upload: CheckInStepState, message: string): void {
  const step = document.querySelector<HTMLElement>('[data-stage="upload"]');
  if (!step) return;
  step.dataset.state = upload;
  const label = step.querySelector(".step-status");
  if (label) label.textContent = message;
}

/*!
 * showStoredWorkflow(): display only the workflow states returned by the
 * backend. Updating a progress indicator never starts or authorizes a worker.
 */
function showStoredWorkflow(data: unknown): void {
  if (typeof data !== "object" || data === null || !("workflow" in data)) return;
  if (typeof data.workflow !== "object" || data.workflow === null) throw new Error(t("Ungueltige Statusanzeige vom Server.", "Invalid status display from the server."));
  const workflow = data.workflow;
  for (const stage of checkInStages) {
    const step = document.querySelector<HTMLElement>(`[data-stage="${stage.key}"]`);
    const state: unknown = Reflect.get(workflow, stage.key);
    if (typeof state !== "string" || !["pending", "active", "complete", "error", "uncertain"].includes(state)) throw new Error(t("Ungueltiger Prozessstatus vom Server.", "Invalid workflow status from the server."));
    if (!step) continue;
    step.dataset.state = state;
    const label = step.querySelector(".step-status");
    if (label) label.textContent = state === "complete" ? t("Abgeschlossen", "Completed") : state === "uncertain" ? t("Unklar - Status pruefen", "Uncertain - check the status")
      : state === "active" ? t("Wird analysiert", "Analysis in progress") : state === "error" ? t("Analyse fehlgeschlagen", "Analysis failed") : t("Noch nicht gestartet", "Not started yet");
  }
}

function showError(error: unknown): void {
  disableDownload();
  const downloadMessage = optionalElement("download-message", HTMLParagraphElement);
  if (downloadMessage) downloadMessage.textContent = t("Kein bestaetigter Download; Status erneut pruefen.", "No confirmed download; check the status again.");
  if (assessmentSummary) assessmentSummary.hidden = true;
  if (auditorResults) { auditorResults.hidden = true; auditorResults.replaceChildren(); }
  output.textContent = error instanceof Error ? translateServiceMessage(error.message) : t("Unbekannter Fehler.", "Unknown error.");
  setStatusMessage(output.textContent);
  if (uploadMessage && !document.getElementById("check-in-panel")?.hidden) uploadMessage.textContent = output.textContent;
}

async function start(): Promise<void> {
  const response = await fetch("/pilot-config", { credentials: "same-origin", redirect: "error", mode: "same-origin" });
  if (!response.ok) throw new Error(t("Cloud-Konfiguration nicht verfuegbar. Bitte die Seite neu laden.", "Cloud configuration unavailable. Please reload the page."));
  await response.json();
  let roles: string[] = [];
  let submitting = false;
  let loadingHistory = false;
  let historyLoaded = false;
  let selectedCheckIn: CheckInListItem | undefined;
  let historyVersion = 0;
  let auditRequestVersion = 0;
  let statusRequestVersion = 0;
  let statusController: AbortController | undefined;
  let statusRequestId: string | undefined;
  let nextHistory: string | null = null;
  const historyItems = new Map<string, CheckInListItem>();
  const limits = optionalElement("limits", HTMLParagraphElement);
  if (limits) limits.textContent = t("UTF-8: .ps1, .psm1, .psd1, .java, .py oder .js; maximal 1 MiB (1.048.576 Bytes). Grosse Skripte werden vollstaendig in ueberlappenden Abschnitten analysiert und benoetigen eine manuelle Freigabe. Kein Code wird ausgefuehrt oder gekuerzt.",
    "UTF-8: .ps1, .psm1, .psd1, .java, .py or .js; maximum 1 MiB (1,048,576 bytes). Large scripts are analysed in full in overlapping sections and require manual approval. No code is executed or truncated.");
  function updateControls(): void {
    if (submit) submit.disabled = submitting || !roles.includes("Submitter") || !requestor?.value
      || !file?.files?.length || !description?.value.trim() || !department?.value.trim();
    if (status) status.disabled = !roles.length || !guid?.value.trim();
    if (audit) audit.disabled = !roles.includes("Audit.Reader") || !guid?.value.trim();
    if (refreshHistory) refreshHistory.disabled = !roles.includes("Submitter") || loadingHistory || submitting;
    if (moreHistory) moreHistory.disabled = !roles.includes("Submitter") || loadingHistory || submitting || !nextHistory;
    if (checkInSelection) checkInSelection.disabled = !roles.includes("Submitter") || submitting || (!historyItems.size && !selectedCheckIn);
    for (const input of [file, description, department]) if (input) input.disabled = submitting;
  }
  updateControls();
  function clearAuditorResults(): void {
    auditRequestVersion++;
    if (auditorResults) { auditorResults.hidden = true; auditorResults.replaceChildren(); output.textContent = ""; }
  }
  guid?.addEventListener("input", () => { if (auditorResults) clearAuditorResults(); updateControls(); });
  for (const input of [file, description, department]) input?.addEventListener("input", () => {
    if (!submitting && !guid?.value.trim()) updateWorkflow("pending", t("Bereit zum Upload", "Ready to upload"));
    updateControls();
  });
  const tabs = ["check-in", "submission-status"].map(id => ({
    tab: optionalElement(`${id}-tab`, HTMLButtonElement),
    panel: optionalElement(`${id}-panel`, HTMLElement),
  }));
  const activateTab = attachTabs(tabs, index => { if (index === 1) void loadHistory(true); });

  /*!
   * call(): shared JSON API boundary for this client and delegated modules.
   * Same-origin session cookies are used; redirects are rejected so a sign-in
   * HTML page cannot masquerade as an API response. No bearer token is stored.
   * display=false keeps background requests from changing the current GUID,
   * raw response panel or workflow; their callers must reject stale results.
   */
  async function call(path: string, options: RequestInit = {}, display = true): Promise<unknown> {
    if (display) {
      output.textContent = t("Vorgang laeuft. Bitte warten...", "Operation in progress. Please wait...");
      if (assessmentSummary) assessmentSummary.hidden = true;
    }
    const result = await fetch(path, { ...options, credentials: "same-origin", redirect: "error", mode: "same-origin" });
    if (result.status === 401) throw new Error(t("Die Anmeldesitzung ist abgelaufen. Bitte die Seite neu laden, um sich erneut anzumelden.", "Your sign-in session has expired. Please reload the page to sign in again."));
    if (!result.headers.get("content-type")?.includes("application/json")) {
      throw new Error(t(`HTTP ${result.status}: Keine gueltige API-Antwort. Bitte die Seite neu laden.`, `HTTP ${result.status}: Invalid API response. Please reload the page.`));
    }
    const data: unknown = await result.json();
    if (display) output.textContent = JSON.stringify(data, null, 2);
    if (display && guid && typeof data === "object" && data !== null) {
      if ("submissionId" in data && typeof data.submissionId === "string") guid.value = data.submissionId;
      if ("manifest" in data && typeof data.manifest === "object" && data.manifest !== null
        && "id" in data.manifest && typeof data.manifest.id === "string") guid.value = data.manifest.id;
    }
    if (!result.ok) {
      if (path === "/api/admin/certificates/pfx/validate" && result.status === 400
        && typeof data === "object" && data !== null && "message" in data && data.message === "Falsches Passwort") {
        throw new Error(translateServiceMessage(data.message));
      }
      const errorData = typeof data === "object" && data !== null && "message" in data && typeof data.message === "string"
        ? { ...data, message: translateServiceMessage(data.message) } : data;
      throw new Error(`HTTP ${result.status}\n${JSON.stringify(errorData, null, 2)}`);
    }
    if (display) {
      showStoredWorkflow(data);
      if (checkInSelection) rememberSelectedCheckIn(data);
      if (roles.includes("Submitter")) showAssessment(data);
    }
    return data;
  }
  /*!
   * Status concurrency: invalidateStatus() cancels the previous fetch and bumps
   * a generation counter. loadRequestorStatus() also rechecks the selected GUID
   * and role after awaiting the API, preventing late responses from exposing
   * another selection's assessment or re-enabling an obsolete download.
   */
  function invalidateStatus(): void {
    statusRequestVersion++;
    statusController?.abort();
    statusController = undefined;
    statusRequestId = undefined;
  }
  async function loadRequestorStatus(): Promise<void> {
    const id = guid?.value.trim();
    if (!id || !roles.includes("Submitter") || submitting || statusRequestId === id) return;
    invalidateStatus();
    const version = statusRequestVersion;
    const controller = new AbortController();
    statusController = controller;
    statusRequestId = id;
    try {
      const data = await call(`/api/submissions/${encodeURIComponent(id)}`,
        { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]) }, false);
      if (version !== statusRequestVersion || guid?.value.trim() !== id || !roles.includes("Submitter")) return;
      rememberSelectedCheckIn(data);
      showStoredWorkflow(data);
      showAssessment(data);
      output.textContent = JSON.stringify(data, null, 2);
      if (statusMessage && !statusMessage.textContent?.startsWith(t("Upload abgeschlossen", "Upload completed"))) setStatusMessage("");
    } catch (error) {
      if (version === statusRequestVersion && !controller.signal.aborted && guid?.value.trim() === id) showError(error);
    } finally {
      if (version === statusRequestVersion) {
        statusController = undefined;
        statusRequestId = undefined;
      }
    }
  }
  const administration = attachAdministration(call, refreshIdentity);
  const approvals = attachApprovals(call, refreshIdentity);
  function renderCheckIns(): void {
    if (!checkInSelection) return;
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.disabled = true;
    placeholder.textContent = t("Check-in auswaehlen", "Select a check-in");
    checkInSelection.replaceChildren(placeholder);
    const items = new Map(historyItems);
    if (selectedCheckIn) items.set(selectedCheckIn.id, selectedCheckIn);
    for (const item of [...items.values()].sort((left, right) =>
      right.submittedAt.localeCompare(left.submittedAt) || left.id.localeCompare(right.id))) {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = `${new Date(item.submittedAt).toLocaleString(browserLocale())} - ${item.filename}`;
      checkInSelection.append(option);
    }
    checkInSelection.value = selectedCheckIn?.id ?? "";
  }
  function selectCheckIn(item: CheckInListItem | undefined): void {
    if (selectedCheckIn?.id !== item?.id) showAssessment({});
    selectedCheckIn = item;
    if (checkInSelection && guid) guid.value = item?.id ?? "";
    if (submissionDescription) submissionDescription.value = item?.description ?? "";
    if (submissionDepartment) submissionDepartment.value = item?.department ?? "";
    renderCheckIns();
  }
  function rememberSelectedCheckIn(data: unknown): void {
    if (typeof data !== "object" || data === null || !("manifest" in data)) return;
    const item = checkInListItemFromManifest(data.manifest);
    if (item.id !== guid?.value.trim()) throw new Error(t("Ungueltige Check-in-Angaben vom Server.", "Invalid check-in details from the server."));
    historyItems.set(item.id, item);
    selectCheckIn(item);
  }
  if (checkInSelection) checkInSelection.onchange = () => {
    if (!roles.includes("Submitter") || submitting) return;
    const item = historyItems.get(checkInSelection.value)
      ?? (selectedCheckIn?.id === checkInSelection.value ? selectedCheckIn : undefined);
    if (!item) { showError(new Error(t("Bitte einen geladenen Check-in auswaehlen.", "Please select a loaded check-in."))); return; }
    invalidateStatus();
    selectCheckIn(item);
    showAssessment({});
    showStoredWorkflow({ workflow: Object.fromEntries(checkInStages.map(stage => [stage.key, "pending"])) });
    output.textContent = t("Status wird geladen...", "Loading status...");
    setStatusMessage("");
    updateControls();
    void loadRequestorStatus();
  };
  /*!
   * loadHistory(): fetch the requestor's paged check-ins, not a global index.
   * Validate each page and continuation token before merging it. Resetting the
   * list retains the selected item; a generation counter rejects old responses
   * after permissions/history are cleared. An incomplete list is shown as an
   * error, never silently presented as the complete history.
   */
  async function loadHistory(reset: boolean): Promise<void> {
    if (!checkInSelection || loadingHistory) return;
    if (!roles.includes("Submitter")) {
      historyNotice(t("Berechtigung noch nicht bestaetigt. Bitte Seite neu laden.", "Permission not yet confirmed. Please reload the page."));
      return;
    }
    const version = ++historyVersion;
    loadingHistory = true;
    if (reset) {
      historyItems.clear();
      if (selectedCheckIn) historyItems.set(selectedCheckIn.id, selectedCheckIn);
      renderCheckIns();
      nextHistory = null;
      if (moreHistory) moreHistory.hidden = true;
    }
    if (historyMessage) historyMessage.textContent = t("Check-ins werden geladen...", "Loading check-ins...");
    updateControls();
    try {
      const query = nextHistory ? `?continuationToken=${encodeURIComponent(nextHistory)}` : "";
      const data = await call(`/api/check-ins${query}`, {}, false);
      if (version !== historyVersion) return;
      if (!roles.includes("Submitter")) throw new Error(t("Berechtigung noch nicht bestaetigt. Bitte Seite neu laden.", "Permission not yet confirmed. Please reload the page."));
      if (typeof data !== "object" || data === null
        || !("items" in data) || !Array.isArray(data.items) || data.items.length > 50
        || !data.items.every(isCheckInListItem)
        || !("continuationToken" in data) || !(data.continuationToken === null
          || (typeof data.continuationToken === "string" && data.continuationToken.length > 0))) {
        throw new Error(t("Server lieferte keine gueltige Check-in-Liste.", "The server did not return a valid check-in list."));
      }
      if (nextHistory && data.continuationToken === nextHistory) throw new Error(t("Listenfortsetzung ist zyklisch.", "List continuation is cyclic."));
      nextHistory = data.continuationToken;
      for (const item of data.items) historyItems.set(item.id, item);
      historyLoaded = true;
      renderCheckIns();
      if (moreHistory) moreHistory.hidden = nextHistory === null;
      if (historyMessage) historyMessage.textContent = nextHistory
        ? t(`${historyItems.size} eigene Eintraege geladen. Weitere Speicherabschnitte sind verfuegbar.`, `${historyItems.size} of your entries loaded. More storage sections are available.`)
        : historyItems.size ? t(`Alle ${historyItems.size} eigenen Eintraege sind geladen.`, `All ${historyItems.size} of your entries are loaded.`) : t("Noch keine eigenen Check-ins vorhanden.", "You have no check-ins yet.");
    } catch (error) {
      if (version === historyVersion) {
        const message = error instanceof Error ? translateServiceMessage(error.message) : t("Unbekannter Fehler.", "Unknown error.");
        historyNotice(t(`Liste nicht vollstaendig geladen: ${message}`, `List not fully loaded: ${message}`));
      }
    } finally {
      loadingHistory = false;
      updateControls();
    }
  }
  function historyNotice(text: string): void {
    if (historyMessage) historyMessage.textContent = text; else setStatusMessage(text);
  }
  if (refreshHistory) refreshHistory.onclick = () => { void loadHistory(true); };
  if (moreHistory) moreHistory.onclick = () => { void loadHistory(false); };
  /*!
   * Upload boundary: size/required-field checks provide early feedback only;
   * the server validates the original bytes and caller independently. FileReader
   * encodes bytes as base64 without running the source. STORED confirms durable
   * check-in, not successful analysis/approval/signing. An uncertain response
   * asks the user to inspect the GUID/audit instead of automatically resubmitting.
   */
  if (submit && file && description && department) submit.onclick = () => {
    const selected = file.files?.[0];
    if (!selected) { showError(new Error(t("Bitte eine Datei auswaehlen.", "Please select a file."))); return; }
    if (!selected.size || selected.size > MAX_FILE_BYTES) { showError(new Error(t("Dateigroesse muss 1 bis 1.048.576 Bytes (1 MiB) sein.", "File size must be 1 to 1,048,576 bytes (1 MiB)."))); return; }
    if (!description.value.trim() || !department.value.trim()) { showError(new Error(t("Beschreibung und Abteilung ausfuellen.", "Complete the description and department."))); return; }
    submitting = true;
    invalidateStatus();
    if (uploadMessage) uploadMessage.textContent = "";
    setStatusMessage("");
    if (guid) guid.value = "";
    selectCheckIn(undefined);
    showAssessment({});
    showStoredWorkflow({ workflow: Object.fromEntries(checkInStages.map(stage => [stage.key, "pending"])) });
    activateTab(1);
    updateWorkflow("active", t("Wird hochgeladen und gespeichert", "Uploading and storing"));
    updateControls();
    void (async () => {
      const contentBase64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(new Error(t("Datei konnte nicht gelesen werden.", "The file could not be read.")));
        reader.onload = () => {
          if (typeof reader.result !== "string" || !reader.result.includes(",")) {
            reject(new Error(t("Datei konnte nicht kodiert werden.", "The file could not be encoded.")));
            return;
          }
          resolve(reader.result.slice(reader.result.indexOf(",") + 1));
        };
        reader.readAsDataURL(selected);
      });
      const result = await call("/api/check-ins", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: selected.name, contentBase64, description: description.value.trim(), department: department.value.trim() }),
      });
      if (!guid?.value || typeof result !== "object" || result === null || !("status" in result) || result.status !== "STORED") {
        throw new Error(t("Speicherung wurde vom Server nicht bestaetigt. Audit-GUID und Status pruefen.", "Storage was not confirmed by the server. Check the audit GUID and status."));
      }
      file.value = "";
      description.value = "";
      department.value = "";
      updateSelectedFilePath();
      output.textContent = t(`Upload abgeschlossen. Audit-GUID: ${guid?.value}\nDatei und Angaben sind gespeichert.\n${
        "staticAnalysis" in result ? "Statische Analyse (PSScriptAnalyzer bzw. Semgrep), Gitleaks und anschliessende KI-Sicherheitsbewertung sind dauerhaft vorgemerkt und starten asynchron. Der Status wird alle 10 Sekunden aktualisiert."
          : "Codeanalyse, Approval und Signierung wurden noch nicht gestartet."}`,
        `Upload completed. Audit-GUID: ${guid?.value}\nThe file and details are stored.\n${
        "staticAnalysis" in result ? "Static analysis (PSScriptAnalyzer or Semgrep), Gitleaks and the subsequent AI security assessment are durably queued and start asynchronously. The status is refreshed every 10 seconds."
          : "Code analysis, approval and signing have not started yet."}`);
      setStatusMessage(output.textContent);
    })().catch(error => {
      updateWorkflow("uncertain", t("Nicht bestaetigt - Audit-GUID und Status pruefen", "Unconfirmed - check the audit GUID and status"));
      showError(error);
    }).finally(() => { submitting = false; updateControls(); });
  };
  async function loadAuditor(kind: "analysis" | "audit"): Promise<void> {
    clearAuditorResults();
    const version = auditRequestVersion;
    const id = guid?.value.trim();
    if (!id || !roles.includes("Audit.Reader")) {
      showError(new Error(t("Audit-GUID und bestaetigte Auditor-Berechtigung erforderlich.", "An audit GUID and confirmed auditor permission are required.")));
      return;
    }
    output.textContent = t("Nachweise werden geladen...", "Loading evidence...");
    try {
      const path = kind === "analysis" ? `/api/submissions/${encodeURIComponent(id)}` : `/api/audit?submissionId=${encodeURIComponent(id)}`;
      const data = await call(path, {}, false);
      if (version !== auditRequestVersion || guid?.value.trim() !== id) return;
      if (kind === "analysis" && auditorResults) renderAuditAnalysis(auditorResults, data);
      output.textContent = JSON.stringify(data, null, 2);
    } catch (error) {
      if (version === auditRequestVersion) showError(error);
    }
  }
  if (status && guid) status.onclick = () => {
    if (auditorResults) void loadAuditor("analysis");
    else void loadRequestorStatus();
  };
  if (audit && guid) audit.onclick = () => {
    if (auditorResults) void loadAuditor("audit");
    else void call(`/api/audit?submissionId=${encodeURIComponent(guid.value.trim())}`).catch(showError);
  };
  /*!
   * refreshIdentity(): temporarily disable privileged controls, then accept only
   * known roles/pages from /api/me. Child modules receive their authorization
   * state explicitly. Losing a role clears related cached results and downloads;
   * denyIdentity() clears everything on an unconfirmed identity. The server,
   * not these client-side flags or navigation links, enforces access control.
   */
  async function refreshIdentity(): Promise<void> {
    roles = [];
    updateControls();
    const identity = await call("/api/me", {}, false);
    if (typeof identity !== "object" || identity === null || !("roles" in identity)
      || !Array.isArray(identity.roles) || !identity.roles.length
      || !identity.roles.every((role: unknown): role is string =>
        typeof role === "string" && rolePages.some(entry => entry.role === role))
      || !("page" in identity) || !rolePages.some(entry => entry.path === identity.page)
      || !("pages" in identity) || !Array.isArray(identity.pages) || !identity.pages.length
      || !identity.pages.every((path: unknown): path is string => typeof path === "string" && rolePages.some(entry => entry.path === path))) {
      throw new Error(t("Server lieferte keine gueltigen Gruppenrechte.", "The server did not return valid group permissions."));
    }
    roles = identity.roles;
    if (!roles.includes("Audit.Reader") && auditorResults) clearAuditorResults();
    if (!roles.includes("Submitter")) { invalidateStatus(); clearHistory(); }
    administration.setAuthorized(roles.includes("Administrator"));
    approvals.setAuthorized(roles.includes(approvals.role));
    if (!roles.includes("Submitter")) {
      disableDownload();
    }
    if (requestor) {
      if (!("displayName" in identity) || typeof identity.displayName !== "string" || !identity.displayName.trim()) {
        throw new Error(t("Der verifizierte Entra-Anzeigename fehlt. Check-in ist nicht moeglich.", "The verified Entra display name is missing. Check-in is not possible."));
      }
      requestor.value = identity.displayName;
    }
    const allowedPages = identity.pages;
    const navigation = element("navigation", HTMLElement);
    navigation.replaceChildren();
    for (const entry of rolePages.filter(entry => allowedPages.includes(entry.path))) {
      const link = document.createElement("a");
      link.href = entry.path;
      link.textContent = entry.label;
      if (entry.path === document.body.dataset.page) link.setAttribute("aria-current", "page");
      navigation.append(link);
    }
    if (!allowedPages.includes(document.body.dataset.page ?? "")) {
      location.replace(String(identity.page));
      return;
    }
    element("identity", HTMLParagraphElement).textContent = t(`Angemeldet. Gruppenrechte: ${roles.join(", ")}`, `Signed in. Group permissions: ${roles.join(", ")}`);
    updateControls();
    if (checkInSelection && roles.includes("Submitter") && !historyLoaded
      && !document.getElementById("submission-status-panel")?.hidden) void loadHistory(true);
  }
  const denyIdentity = (error: unknown) => {
    administration.setAuthorized(false);
    approvals.setAuthorized(false);
    disableDownload();
    clearAuditorResults();
    if (assessmentSummary) assessmentSummary.hidden = true;
    roles = [];
    invalidateStatus();
    clearHistory();
    if (requestor) requestor.value = "";
    element("navigation", HTMLElement).replaceChildren();
    element("identity", HTMLParagraphElement).textContent = t("Anmeldung oder Berechtigungen nicht bestaetigt.", "Sign-in or permissions unconfirmed.");
    updateControls();
    showError(error);
  };
  function clearHistory(): void {
    historyVersion++;
    historyLoaded = false;
    historyItems.clear();
    selectCheckIn(undefined);
    nextHistory = null;
    if (moreHistory) moreHistory.hidden = true;
    if (historyMessage) historyMessage.textContent = t("Berechtigung fuer eigene Check-ins nicht bestaetigt.", "Permission for your check-ins is unconfirmed.");
  }
  /*!
   * Polling lifecycle: refresh identity every 30 seconds and the selected
   * requestor status every 10 seconds, only while the document is visible.
   * pagehide cancels status work; pageshow restores polling after a browser
   * back/forward-cache restore. These timers query status; they do not schedule
   * analysis or signing jobs.
   */
  await refreshIdentity().catch(denyIdentity);
  let refreshing = false;
  const refresh = () => {
    if (refreshing || document.hidden) return;
    refreshing = true;
    void refreshIdentity().catch(denyIdentity).finally(() => { refreshing = false; });
  };
  window.setInterval(refresh, 30000);
  document.addEventListener("visibilitychange", refresh);
  if (optionalElement("submission-status-panel", HTMLElement)) {
    const refreshStatus = () => { if (!document.hidden) void loadRequestorStatus(); };
    let timer = window.setInterval(refreshStatus, 10000);
    document.addEventListener("visibilitychange", refreshStatus);
    window.addEventListener("pagehide", () => { window.clearInterval(timer); invalidateStatus(); });
    window.addEventListener("pageshow", event => {
      if (event.persisted) { timer = window.setInterval(refreshStatus, 10000); refreshStatus(); }
    });
  }
}

void start().catch(showError);
