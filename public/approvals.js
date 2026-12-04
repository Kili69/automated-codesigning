import { translate as t } from "/language.js";

const role = document.getElementById("approver-role");
const refreshButton = document.getElementById("refresh-approvals");
const message = document.getElementById("approval-message");
const list = document.getElementById("approval-list");
let busy = false;

function textElement(tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  return element;
}

async function loadApprovals() {
  list.replaceChildren();
  if (role.value !== "codesigning-approver") {
    message.textContent = t("Kein Zugriff in dieser Testrolle. Codesigning Approver auswaehlen, um die Berechtigung zu simulieren.", "No access with this test role. Select Codesigning Approver to simulate permission.");
    return;
  }
  refreshButton.disabled = true;
  role.disabled = true;
  message.textContent = t("Simulierte Approvals werden geladen ...", "Loading simulated approvals ...");
  try {
    const response = await fetch("/api/test/approvals", {
      headers: { "X-Simulated-Role": role.value }, signal: AbortSignal.timeout(10_000)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message ?? `HTTP ${response.status}`);
    if (data.mode !== "simulation" || !Array.isArray(data.approvals)) throw new Error(t("Ungueltige Antwort.", "Invalid response."));
    const pending = data.approvals.filter(record => record.status === "PENDING");
    message.textContent = t(`${pending.length} offene simulierte Approvals. Keine echte Entra-Identitaet; keine Signierfreigabe.`, `${pending.length} pending simulated approvals. No real Entra identity; no signing permission.`);
    for (const record of data.approvals) renderApproval(record);
  } catch (error) {
    message.textContent = t("Fehler: ", "Error: ") + (error instanceof Error ? error.message : t("Laden fehlgeschlagen.", "Loading failed."));
  } finally {
    role.disabled = false;
    refreshButton.disabled = false;
  }
}

function renderApproval(record) {
  const card = document.createElement("section");
  card.className = "approval-card";
  card.append(
    textElement("h2", record.manifest.filename),
    textElement("p", t(`Einstufung: ${record.risk} | Status: ${record.status}`, `Rating: ${record.risk} | Status: ${record.status}`)),
    textElement("p", t(`Prozess-ID: ${record.manifest.submissionId}`, `Process ID: ${record.manifest.submissionId}`)),
    textElement("p", `Commit: ${record.commitId}`),
    textElement("p", `SHA-256: ${record.manifest.sha256}`),
    textElement("p", t("Begruendung (synthetisch): ", "Reason (synthetic): ") + record.reason)
  );
  const details = document.createElement("details");
  details.append(textElement("summary", t("Alle simulierten Analyseergebnisse anzeigen", "Show all simulated analysis results")),
    textElement("pre", JSON.stringify(record.security, null, 2)));
  card.append(details);
  if (record.status === "PENDING") {
    const label = textElement("label", t("Pflichtkommentar vor Approve oder Reject (1 bis 2000 Zeichen)", "Required comment before approval or rejection (1 to 2000 characters)"));
    const comment = document.createElement("textarea");
    comment.id = `comment-${record.manifest.submissionId}`;
    comment.maxLength = 2000;
    comment.required = true;
    label.htmlFor = comment.id;
    const actions = document.createElement("div");
    actions.className = "approval-actions";
    const buttons = ["APPROVE", "REJECT"].map(action => {
      const button = textElement("button", action === "APPROVE" ? t("Approve (simuliert)", "Approve (simulated)") : t("Reject (simuliert)", "Reject (simulated)"));
      button.type = "button";
      button.disabled = true;
      button.addEventListener("click", () => decide(record, action, comment.value));
      return button;
    });
    comment.addEventListener("input", () => {
      for (const button of buttons) button.disabled = busy || comment.value.trim().length === 0;
    });
    actions.append(...buttons);
    card.append(label, comment, actions);
  } else if (record.decision) {
    card.append(textElement("p", t(`${record.decision.action} durch ${record.decision.actor.id} (nicht authentifiziert) um ${record.decision.occurredAt}`, `${record.decision.action} by ${record.decision.actor.id} (not authenticated) at ${record.decision.occurredAt}`)),
      textElement("p", t("Kommentar: ", "Comment: ") + record.decision.comment));
  }
  list.append(card);
}

async function decide(record, action, comment) {
  if (busy || !comment.trim() || role.value !== "codesigning-approver") return;
  busy = true;
  role.disabled = true;
  refreshButton.disabled = true;
  for (const input of list.querySelectorAll("button, textarea")) input.disabled = true;
  message.textContent = t("Entscheidung und Audit werden simuliert ...", "Simulating decision and audit ...");
  let outcome;
  try {
    const response = await fetch(`/api/test/approvals/${record.manifest.submissionId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Simulated-Role": role.value },
      body: JSON.stringify({ action, comment, commitId: record.commitId, sha256: record.manifest.sha256 }),
      signal: AbortSignal.timeout(10_000)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message ?? `HTTP ${response.status}`);
    if (data.mode !== "simulation" || data.signingAllowed !== false) throw new Error(t("Ungueltige Antwort.", "Invalid response."));
    outcome = t(`SIMULIERT: ${action} fuer ${record.manifest.filename} auditiert. Keine Signierung.`, `SIMULATED: ${action} audited for ${record.manifest.filename}. No signing.`);
  } catch (error) {
    outcome = t("Fehler / Ausgang pruefen: ", "Error / check outcome: ") + (error instanceof Error ? error.message : t("Entscheidung fehlgeschlagen.", "Decision failed.")) + t(" Nicht blind wiederholen.", " Do not blindly repeat.");
  } finally {
    busy = false;
    await loadApprovals();
    message.textContent = outcome;
  }
}

role.addEventListener("change", loadApprovals);
refreshButton.addEventListener("click", loadApprovals);
loadApprovals();
