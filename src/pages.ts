import { renderLayout } from "./layout.js";
import { createTranslator, type Language } from "./i18n.js";

export function renderPage(page: "check-in" | "audit" | "approvals", localUploadTest = false, simulateWorkflow = false, siteTitle?: string, language: Language = "de"): string {
  const t = createTranslator(language);
  const content = page === "check-in"
    ? localUploadTest ? `<h1>${t("Lokaler SHA-256-Upload-Test", "Local SHA-256 upload test")}</h1>
      <p>${simulateWorkflow
        ? t("SIMULATION: Datei, Commit und Audit bleiben nur im Arbeitsspeicher bis zum Serverneustart. Kein echtes GitHub oder Azure. Benutzer nicht authentifiziert.", "SIMULATION: file, commit and audit remain only in memory until the server restarts. No real GitHub or Azure. Users are not authenticated.")
        : t("Kein Check-in: Die Datei wird nur im Arbeitsspeicher verarbeitet, nicht gespeichert und nicht an GitHub oder Azure uebertragen. Keine Anmeldung im lokalen Testmodus.", "Not a check-in: the file is processed only in memory, not stored or sent to GitHub or Azure. No sign-in in local test mode.")}</p>
      <p>${t("Genau eine .ps1-, .psm1-, .psd1-, .java-, .py- oder .js-Datei, maximal 1.048.576 Bytes (1 MiB).\n      Dateinamen bitte nur mit ASCII-Buchstaben, Ziffern, Leerzeichen, Punkt, Bindestrich oder Unterstrich.", "Exactly one .ps1, .psm1, .psd1, .java, .py or .js file, maximum 1,048,576 bytes (1 MiB). Filenames may contain only ASCII letters, digits, spaces, periods, hyphens or underscores.")}</p>
      <label for="file">${t("Datei auswaehlen", "Select file")}</label>
      <input id="file" type="file" accept=".ps1,.psm1,.psd1,.java,.py,.js">
      ${simulateWorkflow ? `<label for="security-scenario">${t("Security-Testszenario (keine echte Codeanalyse)", "Security test scenario (not real code analysis)")}</label>
      <select id="security-scenario">
        <option value="standard">${t("Standard Approval (simuliert LOW)", "Standard Approval (simulated LOW)")}</option>
        <option value="ai-medium">${t("KI MEDIUM: Standard Approval", "AI MEDIUM: Standard Approval")}</option>
        <option value="ai-high">${t("KI HIGH: Security Review", "AI HIGH: Security Review")}</option>
        <option value="ai-critical">${t("KI CRITICAL: Security Review", "AI CRITICAL: Security Review")}</option>
        <option value="sast-high">${t("SAST HIGH: Standard Approval laut Folienregel", "SAST HIGH: Standard Approval according to the slide policy")}</option>
        <option value="sast-critical">SAST CRITICAL: BLOCK</option>
        <option value="secret">${t("Secret erkannt: BLOCK", "Secret detected: BLOCK")}</option>
        <option value="malware">${t("Malware erkannt: BLOCK", "Malware detected: BLOCK")}</option>
        <option value="incomplete">${t("Scan unvollstaendig: BLOCK", "Incomplete scan: BLOCK")}</option>
        <option value="hash-mismatch">${t("Snapshot-Hash abweichend: BLOCK", "Snapshot hash mismatch: BLOCK")}</option>
      </select>
      <p>${t("Die Auswahl erzeugt nur synthetische Testbefunde, unabhaengig vom Dateiinhalt.\n      Kein Scanner, kein KI-Aufruf, keine Codeausfuehrung und keine echte Freigabe.", "The selection generates only synthetic findings, regardless of file content. No scanner, AI call, code execution or real approval.")}</p>` : ""}
      <button id="checksum" type="button" data-simulation="${simulateWorkflow}">${simulateWorkflow ? t("Check-in und Audit simulieren", "Simulate check-in and audit") : t("Hochladen und SHA-256 berechnen", "Upload and calculate SHA-256")}</button>
      <pre id="result" role="status" aria-live="polite"></pre>
      ${simulateWorkflow ? '<pre id="security-result" role="status" aria-live="polite"></pre>' : ""}
      <script type="module" src="/checksum.js"></script>`
    : `<h1>Check-in</h1>
      <p>${t("Vorgesehen: genau eine .ps1-, .psm1-, .psd1-, .java-, .py- oder .js-Datei, maximal 1.048.576 Bytes (1 MiB).", "Planned: exactly one .ps1, .psm1, .psd1, .java, .py or .js file, maximum 1,048,576 bytes (1 MiB).")}</p>
      <label for="file">${t("Datei (noch nicht verfügbar)", "File (not yet available)")}</label>
      <input id="file" type="file" accept=".ps1,.psm1,.psd1,.java,.py,.js" disabled>
      <button type="button" disabled>${t("Einreichen – noch nicht verfügbar", "Submit - not yet available")}</button>
      <p>${t("Die Rolle Submitter wird künftig über Microsoft Entra ID geprüft.\n      Aktuell werden keine Dateien angenommen oder übertragen.", "The Submitter role will be checked through Microsoft Entra ID. No files are currently accepted or transferred.")}</p>`
    : page === "approvals" ? `<h1>Codesigning Approvals</h1>
      ${simulateWorkflow ? `<p>${t(`SIMULATION: Keine echte Entra-Gruppenpruefung. Medium, High und Critical
      erscheinen nur ohne harte BLOCK-Entscheidung. LOW wird vorerst nicht weiterverarbeitet.
      Eine simulierte Freigabe erlaubt keine Signierung. Audit nur im RAM.`, "SIMULATION: no real Entra group check. Medium, High and Critical appear only without a hard BLOCK decision. LOW is not processed further yet. A simulated approval does not permit signing. Audit only in RAM.")}</p>
      <label for="approver-role">${t("Lokale Testrolle (frei waehlbar, keine Authentifizierung)", "Local test role (your choice, no authentication)")}</label>
      <select id="approver-role">
        <option value="developer">${t("Developer / kein Approver", "Developer / not an Approver")}</option>
        <option value="codesigning-approver">${t("Codesigning Approver (simuliert)", "Codesigning Approver (simulated)")}</option>
      </select>
      <button id="refresh-approvals" type="button">${t("Liste aktualisieren", "Refresh list")}</button>
      <p id="approval-message" role="status" aria-live="polite"></p>
      <div id="approval-list"></div>
      <script type="module" src="/approvals.js"></script>`
      : `<p>${t("Nicht verfuegbar. Entra-Anmeldung und die Codesigning-Approver-Gruppenpruefung sind noch nicht implementiert.", "Unavailable. Entra sign-in and Codesigning Approver group checks are not yet implemented.")}</p>`}`
    : simulateWorkflow ? `<h1>${t("Simulations-Audit", "Simulation audit")}</h1>
      <p>${t("Nur lokaler Arbeitsspeicher, nicht dauerhaft, nicht revisionssicher.\n      Benutzer sind nicht authentifiziert. Alle Daten gehen beim Serverneustart verloren.", "Local memory only, not persistent or tamper-proof. Users are not authenticated. All data is lost when the server restarts.")}</p>
      <button id="refresh-audit" type="button">${t("Protokoll aktualisieren", "Refresh log")}</button>
      <pre id="audit-result" role="status" aria-live="polite"></pre>
      <script type="module" src="/simulation-audit.js"></script>`
    : `<h1>Audit</h1>
      <p>${t("Audit-Daten sind nicht verfügbar. Es werden keine Beispieldaten als echte Ereignisse angezeigt.", "Audit data is unavailable. Sample data is not presented as real events.")}</p>
      <p>${t("Für den künftigen Zugriff ist die Rolle Audit.Reader erforderlich.\n      Ein unveränderlicher Azure-Storage-Audit-Speicher ist noch nicht angebunden.", "Future access requires the Audit.Reader role. Immutable Azure Storage audit persistence is not yet connected.")}</p>`;

  return renderLayout({
    title: page === "check-in" ? "Check-in" : page === "approvals" ? "Approver" : "Auditor",
    currentPath: `/${page}`,
    language,
    ...(siteTitle !== undefined ? { siteTitle } : {}),
    navigation: [
      { path: "/check-in", label: "Check-in" },
      { path: "/approvals", label: "Approver" },
      { path: "/audit", label: "Auditor" },
    ],
    content: `<aside role="note">${t("Nicht produktionsbereit: Anmeldung, Rollenprüfung, GitHub-Upload und\n    dauerhafte Auditierung fehlen. Diese öffentliche Oberfläche enthält keine internen Daten.", "Not production-ready: sign-in, role checks, GitHub upload and persistent auditing are missing. This public interface contains no internal data.")}</aside>
    ${page === "check-in" ? `<div class="check-in-layout">
      <section aria-label="${t("Datei einreichen", "Submit a file")}">${content}</section>
      <section class="workflow" aria-labelledby="workflow-title">
        <h2 id="workflow-title">${t("Fortschritt", "Progress")}</h2>
        <ol class="workflow-steps" aria-live="polite">
          ${["Upload", t("Checksumme berechnen", "Calculate checksum"), "GitHub Upload", "Security", "Approval", "Code Signing", "Download"].map((label, index) => {
            const available = localUploadTest && (index < 2 || (index < 4 && simulateWorkflow));
            return `<li data-step="${index}" data-state="${available ? "pending" : "unavailable"}">
              <span class="step-number" aria-hidden="true">${index + 1}</span>
              <div><strong>${label}</strong>
                <span class="step-status">${available ? index >= 2 ? t("Simulation bereit", "Simulation ready") : t("Wartet", "Waiting") : t("Noch nicht verfügbar", "Not yet available")}</span>
                ${index === 3 && simulateWorkflow ? `<ol class="security-stages" aria-label="${t("Security-Unterphasen", "Security sub-stages")}">
                  <li>${t("Snapshot / SHA-256 verifizieren", "Verify snapshot / SHA-256")}</li>
                  <li>${t("Statische Scanner: PSScriptAnalyzer / Bandit / Java-SAST; Secrets, Dependencies, Malware", "Static scanners: PSScriptAnalyzer / Bandit / Java-SAST; secrets, dependencies, malware")}</li>
                  <li>${t("KI-Review: nur untrusted Data, keine Ausfuehrung", "AI review: untrusted data only, no execution")}</li>
                  <li>${t("Deterministische Policy: BLOCK / Security Review / Standard Approval", "Deterministic policy: BLOCK / Security Review / Standard Approval")}</li>
                </ol>` : ""}
                ${index === 0 && localUploadTest ? `<progress id="upload-progress" max="100" value="0" aria-label="${t("Datei-Upload", "File upload")}"></progress>` : ""}
              </div>
            </li>`;
          }).join("")}
        </ol>
        <p>${simulateWorkflow ? t("GitHub Upload, Security und Audit werden nur simuliert. Menschliches Approval bleibt Pflicht.", "GitHub upload, security and audit are only simulated. Human approval remains mandatory.") : t("Nur Upload und Prüfsumme sind im lokalen Test verfügbar.", "Only upload and checksum are available in the local test.")}
        ${t("Weitere Prozessschritte folgen später.", "Further workflow steps will follow later.")}</p>
      </section>
    </div>` : content}
  `,
  });
}

export const stylesheet = `
:root {
  color-scheme: light;
  font-family: Inter, "Segoe UI", system-ui, sans-serif;
  color: #182b49;
  background: #fff;
  font-synthesis: none;
  text-rendering: optimizeLegibility;
  --ink: #182b49;
  --muted: #64748b;
  --line: #e1e8f1;
  --surface: #fff;
  --surface-soft: #f7f9fc;
  --brand: #2058a5;
  --brand-strong: #174783;
  --brand-tint: #eaf1fb;
  --success: #16704a;
  --warning: #9a5c08;
  --danger: #a63232;
  --shadow: 0 18px 48px rgb(23 42 74 / 8%);
}
* { box-sizing: border-box; }
body {
  max-width: 82rem;
  min-height: 100vh;
  margin: auto;
  padding: clamp(1rem, 3vw, 2.75rem);
  display: flex;
  flex-direction: column;
  line-height: 1.55;
  background: transparent;
}
.site-header {
  padding: 1.15rem 1.4rem 1rem;
  border: 1px solid rgb(225 232 241 / 85%);
  border-radius: 1.15rem;
  background: rgb(255 255 255 / 92%);
  box-shadow: 0 8px 28px rgb(23 42 74 / 5%);
}
.header-top, nav, .account-menu { display: flex; flex-wrap: wrap; gap: 1rem; align-items: center; }
.header-top { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 40%); }
.site-brand { display: flex; flex-wrap: wrap; gap: .9rem; align-items: center; min-width: 0; }
.site-title { font-size: 1.2rem; font-weight: 750; letter-spacing: -.025em; overflow-wrap: anywhere; }
.account-menu { justify-content: flex-end; max-width: 100%; color: var(--muted); font-size: .88rem; }
.account-menu #identity { flex-basis: 100%; margin: 0; text-align: right; overflow-wrap: anywhere; }
.language-switch { display: inline-flex; flex: none; gap: .15rem; padding: .25rem; border-radius: .8rem; background: var(--brand-tint); }
.language-switch button { min-width: 2.5rem; min-height: 2.25rem; margin: 0; padding: .4rem .6rem; border: 0; border-radius: .55rem; background: transparent; color: var(--muted); font-weight: 750; box-shadow: none; }
.language-switch button:hover:not(:disabled) { background: #fff; box-shadow: none; transform: none; }
.language-switch button[aria-pressed="true"], .language-switch button[aria-pressed="true"]:hover:not(:disabled) { background: var(--brand); color: #fff; }
nav { gap: .45rem; margin-top: 1rem; padding-top: .9rem; border-top: 1px solid var(--line); }
nav a {
  padding: .55rem .9rem;
  border-radius: .65rem;
  color: #435875;
  font-size: .94rem;
  font-weight: 600;
  text-decoration: none;
  transition: background-color .16s ease, color .16s ease, transform .16s ease;
}
nav a:hover { background: var(--surface-soft); color: var(--brand-strong); }
nav a[aria-current] { background: var(--brand-tint); color: var(--brand-strong); }
:where(a, button, input, select, textarea, summary, [tabindex]):focus-visible {
  outline: 3px solid #77a8ed;
  outline-offset: 3px;
}
a { color: var(--brand); }
a:hover { color: var(--brand-strong); }
main {
  min-width: 0;
  margin: 1.5rem 0;
  padding: clamp(1.25rem, 3vw, 2.4rem);
  border: 1px solid rgb(225 232 241 / 90%);
  border-radius: 1.2rem;
  background: var(--surface);
  box-shadow: var(--shadow);
}
main > h1 { margin: 0 0 .45rem; font-size: clamp(1.75rem, 3.4vw, 2.45rem); line-height: 1.15; letter-spacing: -.045em; }
h2 { font-size: clamp(1.2rem, 2vw, 1.55rem); line-height: 1.3; letter-spacing: -.025em; }
h3 { line-height: 1.35; letter-spacing: -.015em; }
p { color: #4a5d78; }
main > aside[role="note"] {
  margin: 1.25rem 0 1.5rem;
  padding: .9rem 1rem;
  border: 1px solid #f1d59d;
  border-left: 4px solid #c27a1b;
  border-radius: .75rem;
  background: #fff8e9;
  color: #714a16;
}
label { display: block; margin: 1.1rem 0 .4rem; color: #344965; font-size: .92rem; font-weight: 650; }
input, select, textarea {
  max-width: 100%;
  min-height: 2.8rem;
  padding: .65rem .8rem;
  border: 1px solid #cdd8e6;
  border-radius: .65rem;
  background: #fff;
  color: var(--ink);
  font: inherit;
  transition: border-color .15s ease, box-shadow .15s ease, background-color .15s ease;
}
input:hover, select:hover, textarea:hover { border-color: #9fb3cc; }
input:focus, select:focus, textarea:focus { border-color: #5b8fd1; box-shadow: 0 0 0 3px rgb(91 143 209 / 15%); outline: 0; }
input[type="file"] { width: 100%; padding: .45rem; background: var(--surface-soft); }
input[type="file"]::file-selector-button {
  margin-right: .75rem;
  padding: .45rem .7rem;
  border: 0;
  border-radius: .45rem;
  background: var(--brand-tint);
  color: var(--brand-strong);
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}
textarea { display: block; width: 100%; resize: vertical; }
button {
  display: inline-flex;
  min-height: 2.75rem;
  align-items: center;
  justify-content: center;
  margin: .7rem .45rem .2rem 0;
  padding: .65rem 1rem;
  border: 1px solid var(--brand);
  border-radius: .65rem;
  background: var(--brand);
  color: #fff;
  font: inherit;
  font-size: .93rem;
  font-weight: 650;
  line-height: 1.25;
  cursor: pointer;
  box-shadow: 0 3px 8px rgb(32 88 165 / 13%);
  transition: background-color .15s ease, border-color .15s ease, box-shadow .15s ease, transform .15s ease;
}
button:hover:not(:disabled) { transform: translateY(-1px); border-color: var(--brand-strong); background: var(--brand-strong); box-shadow: 0 5px 13px rgb(32 88 165 / 19%); }
button:active:not(:disabled) { transform: translateY(0); }
button:disabled { border-color: #dce3ed; background: #e9eef5; color: #77869b; box-shadow: none; cursor: not-allowed; }
#approval-deny:not(:disabled), #admin-management dialog [data-admin-close]:not(:disabled) { border-color: #d5dce7; background: #fff; color: #425570; box-shadow: none; }
#approval-deny:hover:not(:disabled), #admin-management dialog [data-admin-close]:hover:not(:disabled) { border-color: #becbdd; background: #f5f7fb; }
[hidden] { display: none !important; }
[role="tablist"] { display: flex; gap: .35rem; margin-top: 1rem; padding: .35rem; border: 1px solid var(--line); border-radius: .8rem; background: var(--surface-soft); }
[role="tab"] {
  min-height: 2.65rem;
  margin: 0;
  padding: .6rem 1rem;
  border: 1px solid transparent;
  border-radius: .6rem;
  background: transparent;
  color: #52647e;
  box-shadow: none;
  cursor: pointer;
}
[role="tab"]:hover:not(:disabled) { transform: none; background: #fff; color: var(--brand-strong); box-shadow: none; }
[role="tab"][aria-selected="true"] { border-color: #e1e9f4; background: #fff; color: var(--brand-strong); box-shadow: 0 2px 6px rgb(23 42 74 / 7%); }
#check-in-panel input, #check-in-panel textarea { box-sizing: border-box; max-width: 100%; }
#description, #department, #requestor { width: 100%; }
#description { margin-top: .4rem; }
#requestor, #guid[readonly] { background: #f3f6fa; color: #4c5f78; }
.submission-selection { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 1rem; align-items: center; }
.submission-selection select { box-sizing: border-box; width: 100%; }
#signed-download {
  display: inline-flex;
  min-height: 2.8rem;
  align-items: center;
  justify-content: center;
  padding: .65rem 1rem;
  border: 1px solid var(--brand);
  border-radius: .65rem;
  background: var(--brand);
  color: #fff;
  font-size: 1rem;
  font-weight: 700;
  text-decoration: none;
}
#signed-download[aria-disabled="true"] { border-color: #dce3ed; background: #e9eef5; color: #77869b; cursor: not-allowed; }
.submission-details { margin-top: 1.5rem; padding: 1.2rem; border: 1px solid var(--line); border-radius: .85rem; background: var(--surface-soft); }
.submission-detail { display: flex; align-items: baseline; gap: .5rem; margin-top: .75rem; }
.submission-detail label { flex-shrink: 0; margin: 0; }
.submission-detail input { min-width: 0; width: 100%; margin: 0; padding: 0; border: 0; background: transparent; color: inherit; font: inherit; }
.submission-detail #requestor { background: transparent; }
#submission-description { margin-top: .5rem; background: #fff; }
.history-table { max-width: 100%; overflow-x: auto; margin-top: 1rem; border: 1px solid var(--line); border-radius: .75rem; }
.history-table table { width: 100%; min-width: 42rem; border-collapse: collapse; }
.history-table caption { padding: .8rem 1rem; color: #344965; font-weight: 700; text-align: left; }
.history-table th, .history-table td { padding: .8rem .9rem; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
.history-table th { background: #f5f8fc; color: #425570; font-size: .86rem; font-weight: 700; overflow-wrap: normal; white-space: nowrap; }
.history-table tbody tr:last-child td { border-bottom: 0; }
.history-table tbody tr:nth-child(even) { background: #fbfcfe; }
.history-table td { white-space: pre-wrap; }
#admin-management { min-width: 0; overflow-wrap: anywhere; }
.admin-columns { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 20rem), 1fr)); gap: 1rem; margin-top: 1rem; }
.admin-log-filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); gap: 1rem; align-items: end; margin-top: 1.1rem; }
.admin-log-filters label { margin-top: 0; }
.admin-log-filters select { width: 100%; }
#admin-management > [role="tablist"] { flex-wrap: wrap; }
.admin-columns > section { padding: 1rem 1.1rem; border: 1px solid var(--line); border-radius: .8rem; background: var(--surface-soft); }
.admin-columns select[size] { box-sizing: border-box; width: 100%; min-height: 7.5rem; }
#admin-management input { box-sizing: border-box; max-width: 100%; width: 100%; }
#admin-management .admin-checkbox { display: flex; align-items: center; gap: .65rem; }
#admin-management .admin-checkbox input:is([type="checkbox"], [type="radio"]) { flex: 0 0 auto; width: 1.15rem; height: 1.15rem; min-height: 1.15rem; margin: 0; padding: 0; accent-color: var(--brand); }
.admin-email-sender-label { color: #344965; font-size: .92rem; font-weight: 650; }
#admin-management .admin-info { width: 1.5rem; min-height: 1.5rem; margin: 0 .15rem; padding: 0; border-radius: 50%; font-size: .75rem; box-shadow: none; }
.admin-worker-options, .admin-worker-intervals { min-width: 0; margin: 0; padding: 0; border: 0; }
.admin-worker-options { display: grid; gap: 1.25rem; margin: 1.25rem 0 .5rem; }
.admin-worker-scheduled { display: flex; flex-wrap: wrap; align-items: flex-start; column-gap: 2rem; row-gap: .5rem; }
.admin-worker-scheduled > .admin-worker-mode { flex: 0 1 14rem; }
.admin-worker-mode { display: flex; align-items: center; gap: .35rem; min-height: 2rem; }
.admin-worker-intervals { display: grid; gap: .25rem; }
#admin-management .admin-worker-options .admin-checkbox { min-height: 2rem; margin: 0; font-size: 1rem; font-weight: 600; }
#admin-management .admin-signing-slider { appearance: none; display: block; box-sizing: border-box; width: 100%; height: .9rem; min-height: 0; padding: 0; margin: 1.1rem 0 .8rem; border: 0; border-radius: 1rem; background: linear-gradient(to right, #1d6f50, #629742, #b68a17, #be6910, #b93743); --signing-thumb: #b68a17; }
#admin-management .admin-signing-slider[data-mode="manual"] { --signing-thumb: #1d6f50; }
#admin-management .admin-signing-slider[data-mode="low"] { --signing-thumb: #629742; }
#admin-management .admin-signing-slider[data-mode="high"] { --signing-thumb: #be6910; }
#admin-management .admin-signing-slider[data-mode="none"] { --signing-thumb: #b93743; }
#admin-management .admin-signing-slider::-webkit-slider-thumb { appearance: none; width: 1.65rem; height: 1.65rem; border: 3px solid #fff; border-radius: 50%; background: var(--signing-thumb); box-shadow: 0 0 0 1px var(--brand-strong); cursor: pointer; }
#admin-management .admin-signing-slider::-moz-range-thumb { width: 1.3rem; height: 1.3rem; border: 3px solid #fff; border-radius: 50%; background: var(--signing-thumb); box-shadow: 0 0 0 1px var(--brand-strong); cursor: pointer; }
#admin-management .admin-signing-slider:focus-visible { outline: 3px solid #77a8ed; outline-offset: 6px; }
#admin-management .admin-signing-slider:disabled { opacity: .5; }
.admin-signing-options { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: .4rem; font-size: .82rem; text-align: center; }
.admin-signing-options > :first-child { text-align: left; }
.admin-signing-options > :last-child { text-align: right; }
.admin-signing-current { display: block; margin-top: 1rem; color: var(--brand-strong); font-weight: 700; }
.admin-group-options { min-width: 0; }
#admin-management ul { padding-left: 1.2rem; color: #4a5d78; }
#admin-management dialog { box-sizing: border-box; width: min(38rem, 95vw); max-height: 90vh; overflow-y: auto; border: 1px solid var(--line); border-radius: 1rem; padding: 1.5rem; box-shadow: 0 24px 80px rgb(18 35 62 / 24%); }
#admin-management dialog::backdrop { background: rgb(16 31 54 / 48%); backdrop-filter: blur(3px); }
#admin-management :is(#admin-email-sender-help, .admin-worker-help) { width: min(28rem, 95vw); }
#approval-warning { box-sizing: border-box; width: min(34rem, 95vw); border: 1px solid var(--line); border-left: 5px solid #c27a1b; border-radius: 1rem; padding: 1.5rem; box-shadow: 0 24px 80px rgb(18 35 62 / 24%); }
#approval-warning::backdrop { background: rgb(16 31 54 / 48%); backdrop-filter: blur(3px); }
#approval-warning h3 { margin-top: 0; color: #8a4f00; }
#approval-warning .dialog-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: .6rem; margin-top: 1rem; }
#approval-warning-cancel { border-color: #d5dce7; background: #fff; color: #425570; box-shadow: none; }
#approval-warning-continue { border-color: #a35f00; background: #b86b00; }
#admin-management .history-table:focus-visible { outline: 3px solid #77a8ed; outline-offset: 3px; }
#auditor-results { min-width: 0; overflow-wrap: anywhere; }
body[data-page="/audit"] #guid { box-sizing: border-box; max-width: 100%; width: 100%; }
.result-fields { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 14rem), 1fr)); gap: .5rem .75rem; margin: .75rem 0 0; }
.result-fields > div { min-width: 0; padding: .45rem .7rem; border-radius: .55rem; background: #f6f8fb; }
.result-fields > .wide { grid-column: 1 / -1; }
.result-fields dt { margin: 0; color: #5a6b84; font-size: .78rem; font-weight: 700; }
.result-fields dd { margin: .15rem 0 0; color: #1f3350; white-space: pre-wrap; overflow-wrap: anywhere; }
.analysis-card, .approval-card {
  min-width: 0;
  margin-top: 1rem;
  padding: 1.15rem;
  border: 1px solid var(--line);
  border-radius: .85rem;
  background: #fff;
  box-shadow: 0 3px 12px rgb(23 42 74 / 4%);
}
.analysis-card[data-state="UNCERTAIN"], .analysis-card[data-state="FAILED"] { border-left: 4px solid #c27a1b; }
details.analysis-card { margin-top: .6rem; padding: 0; }
details.analysis-card > summary { display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem 1rem; padding: .8rem 1.15rem; border-radius: .85rem; cursor: pointer; list-style: none; }
details.analysis-card > summary::-webkit-details-marker { display: none; }
details.analysis-card > summary::before { content: "▸"; color: var(--brand-strong); font-weight: 700; }
details.analysis-card[open] > summary::before { content: "▾"; }
details.analysis-card > summary:hover { background: #f5f8fd; }
details.analysis-card > summary:focus-visible { outline: 3px solid #77a8ed; outline-offset: 2px; }
details.analysis-card[open] > summary { border-bottom: 1px solid var(--line); border-radius: .85rem .85rem 0 0; }
details.analysis-card > :not(summary) { margin-left: 1.15rem; margin-right: 1.15rem; }
details.analysis-card[open] > :last-child { margin-bottom: 1.15rem; }
.analysis-card-title { color: #182b49; font-weight: 700; }
.analysis-card-status { color: var(--muted); font-size: .9rem; }
#auditor-results .history-table:focus-visible { outline: 3px solid #77a8ed; outline-offset: 3px; }
#approval-console > #approval-list { display: grid; gap: .55rem; margin-top: 1rem; }
#approval-list > button { width: 100%; justify-content: flex-start; margin: 0; border-color: var(--line); background: #fff; color: #2e4564; box-shadow: none; text-align: left; }
#approval-list > button:hover:not(:disabled) { border-color: #b6c9e2; background: #f5f8fd; color: var(--brand-strong); box-shadow: 0 3px 10px rgb(32 88 165 / 8%); }
#approval-results > .approval-submission-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr));
  gap: .45rem .8rem;
  margin: .5rem 0 1rem;
  padding: .8rem 1rem;
  border: 1px solid var(--line);
  border-radius: .75rem;
  background: var(--surface-soft);
}
.approval-submission-summary > div { min-width: 0; }
.approval-submission-summary > .wide { grid-column: 1 / -1; }
.approval-submission-summary dt { color: var(--muted); font-size: .82rem; font-weight: 650; }
.approval-submission-summary dd { margin: .1rem 0 0; overflow-wrap: anywhere; font-weight: 600; white-space: pre-wrap; }
.approval-submission-summary > .wide dd { font-weight: 400; }
#approval-audit-raw, #audit-result, #result, #security-result, #output {
  max-width: 100%;
  padding: 1rem;
  border: 1px solid var(--line);
  border-radius: .7rem;
  background: #f6f8fb;
  color: #344965;
  font: .9rem/1.6 ui-monospace, SFMono-Regular, Consolas, monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
#approval-audit-raw { max-height: 26rem; overflow: auto; }
.audit-timeline { display: grid; gap: .75rem; margin: 1rem 0; padding: 0; list-style: none; }
.audit-entry, .audit-empty {
  min-width: 0;
  padding: .9rem 1rem;
  border: 1px solid var(--line);
  border-left: 4px solid #7d91ac;
  border-radius: .65rem;
  background: #fff;
}
.audit-entry[data-kind="success"] { border-left-color: var(--success); }
.audit-entry[data-kind="warning"] { border-left-color: var(--warning); }
.audit-entry-header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: .35rem 1rem; }
.audit-entry-header h4 { margin: 0; font-size: 1rem; }
.audit-entry-header time, .audit-entry-actor { color: var(--muted); font-size: .9rem; }
.audit-entry p { margin: .35rem 0 0; }
.audit-entry-details { margin: .6rem 0 0; padding-left: 1.2rem; }
.audit-technical { margin: 1rem 0; }
#approval-audit-raw:empty, #output:empty { display: none; }
.audit-technical summary { color: var(--brand-strong); cursor: pointer; font-weight: 650; }
.audit-empty { color: var(--muted); }
#download-message[data-kind="warning"] { color: var(--warning); font-weight: 650; }
.audit-phase-group > details { border: 1px solid var(--line); border-radius: .8rem; background: var(--surface-soft); }
.audit-phase-group > details > summary { display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem 1rem; padding: .75rem 1rem;
  border-left: 4px solid var(--line); border-radius: .8rem; cursor: pointer; list-style: none; }
.audit-phase-group > details > summary::-webkit-details-marker { display: none; }
.audit-phase-group > details > summary::before { content: "▸"; color: var(--brand-strong); }
.audit-phase-group > details[open] > summary::before { content: "▾"; }
.audit-phase-group > details[open] > summary { border-bottom: 1px solid var(--line); border-radius: .8rem .8rem 0 0; }
.audit-phase-group > details > summary[data-kind="success"] { border-left-color: var(--success); }
.audit-phase-group > details > summary[data-kind="warning"] { border-left-color: var(--warning); }
.audit-phase-group > details > summary strong { color: var(--brand-strong); }
.audit-phase-meta { color: var(--muted); font-size: .9rem; }
.audit-phase-group > details > .audit-timeline { margin: 0; padding: .75rem; }
.approval-search { margin: 1rem 0; }
.approval-search-row { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
.approval-search-row input { flex: 1 1 20rem; min-width: 0; margin: 0; }
.approval-search-row button { margin: 0; }
.workflow { border-left: 1px solid var(--line); padding-left: 1.5rem; }
.workflow h2 { margin-top: 0; }
.workflow-steps { list-style: none; padding: 0; margin: 0; }
.workflow-steps > li { display: flex; gap: .8rem; position: relative; padding-bottom: 1.5rem; }
.workflow-steps > li:not(:last-child)::before { content: ""; position: absolute; left: .95rem; top: 2rem; bottom: 0; border-left: 2px solid var(--line); }
.horizontal-workflow { margin-bottom: 1.5rem; padding: 1rem 1.1rem 1.1rem; border: 1px solid var(--line); border-radius: .9rem; background: linear-gradient(135deg, #f8faff, #fff); }
.horizontal-workflow h2 { margin-bottom: .2rem; }
.workflow-scroll { overflow-x: auto; padding: .35rem 0 .6rem; }
.workflow-scroll:focus-visible { outline: 3px solid #77a8ed; outline-offset: 3px; }
.horizontal-workflow .workflow-steps { display: flex; gap: .7rem; }
.horizontal-workflow .workflow-steps > li { flex: 1 0 9rem; flex-direction: column; gap: .55rem; padding: .75rem .65rem .4rem; border-top: 3px solid #dbe3ee; border-radius: .2rem .2rem 0 0; }
.horizontal-workflow .workflow-steps > li:not(:last-child)::before { content: none; }
.horizontal-workflow .step-number { border-radius: 0; clip-path: polygon(0 0, calc(100% - .8rem) 0, 100% 50%, calc(100% - .8rem) 100%, 0 100%, .8rem 50%); }
.horizontal-workflow .workflow-steps > li:first-child .step-number { clip-path: polygon(0 0, calc(100% - .8rem) 0, 100% 50%, calc(100% - .8rem) 100%, 0 100%); }
.horizontal-workflow [data-state="active"] { border-color: #3c78c5; }
.horizontal-workflow [data-state="complete"] { border-color: #2c8a60; }
.horizontal-workflow [data-state="error"] { border-color: #bd4d4d; }
.horizontal-workflow [data-state="uncertain"] { border-color: #c27a1b; }
.security-stages { padding-left: 1.2rem; color: var(--muted); font-size: .82rem; margin-top: .6rem; }
.security-stages li { margin-bottom: .4rem; }
.approval-card textarea { display: block; box-sizing: border-box; width: 100%; min-height: 6rem; margin-top: .5rem; }
.approval-actions { display: flex; gap: .6rem; flex-wrap: wrap; }
.approval-card summary { color: var(--brand-strong); font-weight: 650; cursor: pointer; }
.step-number { display: grid; place-items: center; flex: 0 0 2rem; height: 2rem; border-radius: .7rem; background: #eaf0f8; color: #435a79; font-weight: 750; }
.step-status { display: block; color: var(--muted); font-size: .85rem; margin-top: .2rem; }
[data-state="active"] .step-number { background: #2c68b1; color: #fff; }
[data-state="active"] strong { color: var(--brand-strong); }
[data-state="complete"] .step-number { background: var(--success); color: #fff; }
[data-state="error"] .step-number { background: var(--danger); color: #fff; }
[data-state="uncertain"] .step-number { background: var(--warning); color: #fff; }
[data-state="unavailable"] { color: #718198; }
progress { display: block; width: 100%; max-width: 13rem; height: .65rem; margin-top: .6rem; accent-color: var(--brand); }
.workflow p { font-size: .88rem; }
footer {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 1rem;
  margin-top: auto;
  padding: .8rem 1.4rem;
  border: 1px solid #dce4ef;
  border-radius: .85rem;
  background: rgb(255 255 255 / 92%);
  color: var(--muted);
  font-size: .88rem;
}
.footer-version { display: inline-flex; align-items: center; gap: .65rem; }
.yeti-logo { width: 2.5rem; height: 2.5rem; object-fit: contain; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; }
.check-in-layout { display: grid; grid-template-columns: minmax(0, 1fr) minmax(15rem, .7fr); gap: 2rem; margin-top: 1.5rem; }
.requestor-layout { margin-top: 1.5rem; }
.check-in-content { min-width: 0; }
@media (max-width: 700px) {
  body { padding: 1rem; }
  .site-header { padding: 1rem; }
  .header-top { grid-template-columns: minmax(0, 1fr); gap: .5rem; }
  .account-menu { justify-content: flex-start; }
  .account-menu #identity { text-align: left; }
  nav { gap: .25rem; }
  nav a { padding: .5rem .65rem; }
  main { margin: 1rem 0; }
  .check-in-layout { grid-template-columns: minmax(0, 1fr); }
  .workflow { border-left: 0; border-top: 1px solid var(--line); padding: 1.25rem 0 0; }
  .horizontal-workflow { border: 1px solid var(--line); padding: 1rem; }
}
@media (max-width: 520px) {
  [role="tablist"] { align-items: stretch; flex-direction: column; }
  [role="tab"] { width: 100%; }
  .submission-selection { grid-template-columns: minmax(0, 1fr); }
  #signed-download { width: 100%; }
  .submission-detail { align-items: stretch; flex-direction: column; gap: .2rem; }
  footer { flex-direction: column; gap: .3rem; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; }
}
`;
