import { translate as t } from "/language.js";

const fileInput = document.getElementById("file");
const button = document.getElementById("checksum");
const result = document.getElementById("result");
const uploadProgress = document.getElementById("upload-progress");
const simulateWorkflow = button.dataset.simulation === "true";
const securityScenario = document.getElementById("security-scenario");
const securityResult = document.getElementById("security-result");

function setStep(index, state, message) {
  const step = document.querySelector(`[data-step="${index}"]`);
  step.dataset.state = state;
  step.querySelector(".step-status").textContent = message;
  if (state === "active") step.setAttribute("aria-current", "step");
  else step.removeAttribute("aria-current");
}

function resetProgress() {
  setStep(0, "pending", t("Wartet", "Waiting"));
  setStep(1, "pending", t("Wartet", "Waiting"));
  if (simulateWorkflow) {
    setStep(2, "pending", t("Simulation bereit", "Simulation ready"));
    setStep(3, "pending", t("Simulation bereit", "Simulation ready"));
    securityResult.textContent = "";
  }
  uploadProgress.value = 0;
}

fileInput.addEventListener("change", () => {
  result.textContent = "";
  resetProgress();
});
securityScenario?.addEventListener("change", () => {
  result.textContent = "";
  resetProgress();
});

button.addEventListener("click", () => {
  result.textContent = "";
  resetProgress();
  const file = fileInput.files?.[0];
  if (!file || file.size === 0 || file.size > 1_048_576) {
    result.textContent = t("Bitte eine nicht leere Datei mit maximal 1.048.576 Bytes (1 MiB) auswaehlen.", "Select a non-empty file of at most 1,048,576 bytes (1 MiB).");
    return;
  }
  if (file.name.length > 204 || !/^[a-zA-Z0-9][a-zA-Z0-9._ -]{0,199}\.(ps1|psm1|psd1|java|py|js)$/i.test(file.name)) {
    result.textContent = t("Ungueltiger Dateiname. Erlaubt sind einfache ASCII-Dateinamen mit .ps1, .psm1, .psd1, .java, .py oder .js.", "Invalid filename. Simple ASCII filenames ending in .ps1, .psm1, .psd1, .java, .py or .js are allowed.");
    return;
  }
  button.disabled = true;
  fileInput.disabled = true;
  if (securityScenario) securityScenario.disabled = true;
  setStep(0, "active", t("Wird hochgeladen ...", "Uploading ..."));
  result.textContent = t("Datei wird an den lokalen Testserver uebertragen ...", "Sending file to the local test server ...");
  const request = new XMLHttpRequest();
  let uploadFinished = false;
  const fail = (message, data) => {
    setStep(uploadFinished ? simulateWorkflow ? data?.stage === "security" ? 3 : 2 : 1 : 0, "error",
      data?.stage === "completion-audit" ? t("Simuliert; Abschluss-Audit fehlt", "Simulated; completion audit missing") : t("Fehlgeschlagen / Ausgang unklar", "Failed / outcome uncertain"));
    if (simulateWorkflow && uploadFinished) setStep(1, "pending", t("Kein bestaetigtes Gesamtergebnis", "No confirmed overall result"));
    if (simulateWorkflow) setStep(3, "error", t("Security nicht bestaetigt; Freigabe blockiert", "Security not confirmed; approval blocked"));
    result.textContent = t(`Fehler: ${message}`, `Error: ${message}`);
    if (data?.submissionId) result.textContent += t(`\nProzess-ID: ${data.submissionId}\nPhase: ${data.stage}`, `\nProcess ID: ${data.submissionId}\nStage: ${data.stage}`);
    if (data?.commitId) result.textContent += t(`\nSimulierter Commit: ${data.commitId}`, `\nSimulated commit: ${data.commitId}`);
  };
  const finish = () => {
    button.disabled = false;
    fileInput.disabled = false;
    if (securityScenario) securityScenario.disabled = false;
  };
  request.upload.addEventListener("progress", event => {
    if (event.lengthComputable) {
      const percent = Math.floor(event.loaded / event.total * 100);
      uploadProgress.value = percent;
      setStep(0, "active", t(`Wird hochgeladen ... ${percent} %`, `Uploading ... ${percent} %`));
    }
  });
  request.upload.addEventListener("load", () => {
    uploadFinished = true;
    uploadProgress.value = 100;
    setStep(0, "complete", t("Übertragen (nicht gespeichert)", "Transferred (not stored)"));
    setStep(1, "active", t("Warte auf Serverergebnis ...", "Waiting for server result ..."));
    if (simulateWorkflow) {
      setStep(2, "active", t("Warte auf simulierten Commit und Audit ...", "Waiting for simulated commit and audit ..."));
      setStep(3, "pending", t("Warte auf Commit, Security-Simulation und Evidence ...", "Waiting for commit, security simulation and evidence ..."));
    }
    result.textContent = t("Datei uebertragen; serverseitige Pruefsumme wird erwartet ...", "File transferred; waiting for server-side checksum ...");
  });
  request.addEventListener("load", () => {
    const data = request.response;
    if (request.status < 200 || request.status >= 300) {
      fail(data?.message ?? `HTTP ${request.status}`, data);
      return;
    }
    if (data?.algorithm !== "SHA-256" || !/^[a-f0-9]{64}$/.test(data.sha256) || data.stored !== false ||
      (simulateWorkflow && (data.mode !== "simulation" || typeof data.submissionId !== "string" ||
        typeof data.commitId !== "string" || !data.commitId.startsWith("simulated-") || !data.manifest ||
        data.security?.mode !== "simulation" || data.security.submissionId !== data.submissionId ||
        data.security.commitId !== data.commitId || data.security.sha256 !== data.sha256 ||
        !["BLOCK", "SECURITY_REVIEW", "STANDARD_APPROVAL"].includes(data.security.decision) ||
        data.security.signingAllowed !== false))) {
      fail(t("Ungueltige Serverantwort.", "Invalid server response."));
      return;
    }
    uploadProgress.value = 100;
    setStep(0, "complete", t("Übertragen (nicht gespeichert)", "Transferred (not stored)"));
    setStep(1, "complete", t("Berechnet: SHA-256", "Calculated: SHA-256"));
    result.textContent = t(`Datei: ${data.filename}\nBytes: ${data.sizeBytes}\nSHA-256: ${data.sha256}\nNicht gespeichert; kein Check-in.`,
      `File: ${data.filename}\nBytes: ${data.sizeBytes}\nSHA-256: ${data.sha256}\nNot stored; not a check-in.`);
    if (simulateWorkflow) {
      setStep(2, "complete", t("SIMULIERT; Audit nur im Speicher", "SIMULATED; audit only in memory"));
      result.textContent = t(`SIMULATION - kein echter GitHub-Commit!\nProzess-ID: ${data.submissionId}\nSimulierter Commit: ${data.commitId}\nAudit: nur Arbeitsspeicher, nicht revisionssicher`,
        `SIMULATION - not a real GitHub commit!\nProcess ID: ${data.submissionId}\nSimulated commit: ${data.commitId}\nAudit: memory only, not tamper-proof`) + `\n\nmanifest.json:\n${JSON.stringify(data.manifest, null, 2)}`;
      setStep(3, data.security.decision === "BLOCK" ? "error" : "complete",
        t(`SIMULIERT: ${data.security.decision}; keine Freigabe`, `SIMULATED: ${data.security.decision}; no approval`));
      securityResult.textContent = t("SECURITY-SIMULATION - KEINE ECHTE SICHERHEITSPRUEFUNG", "SECURITY SIMULATION - NOT A REAL SECURITY CHECK") + `\n${JSON.stringify(data.security, null, 2)}`;
    }
  });
  request.addEventListener("error", () => fail(t("Server nicht erreichbar.", "Server unreachable.")));
  request.addEventListener("timeout", () => fail(t("Zeitlimit von 30 Sekunden ueberschritten.", "30-second time limit exceeded.")));
  request.addEventListener("abort", () => fail(t("Upload abgebrochen.", "Upload cancelled.")));
  request.addEventListener("loadend", finish);
  try {
    request.open("POST", simulateWorkflow ? "/api/test/submissions" : "/api/test/checksum");
    request.responseType = "json";
    request.timeout = 30_000;
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.setRequestHeader("X-File-Name", file.name);
    if (simulateWorkflow) request.setRequestHeader("X-Security-Scenario", securityScenario.value);
    request.send(file);
  } catch (error) {
    fail(error instanceof Error ? error.message : t("Upload fehlgeschlagen.", "Upload failed."));
    finish();
  }
});
