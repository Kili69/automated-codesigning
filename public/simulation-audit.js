import { translate as t } from "/language.js";

const refreshButton = document.getElementById("refresh-audit");
const auditResult = document.getElementById("audit-result");

async function refreshAudit() {
  refreshButton.disabled = true;
  auditResult.textContent = t("Simulations-Protokoll wird geladen ...", "Loading simulation log ...");
  try {
    const response = await fetch("/api/test/audit", { signal: AbortSignal.timeout(10_000) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message ?? `HTTP ${response.status}`);
    if (data.mode !== "simulation" || data.persistent !== false || !Array.isArray(data.events)) {
      throw new Error(t("Ungueltige Simulationsantwort.", "Invalid simulation response."));
    }
    auditResult.textContent = data.events.length === 0
      ? t("Noch keine simulierten Ereignisse seit dem letzten Serverstart.", "No simulated events since the last server start.")
      : t("SIMULATION - nicht dauerhaft und nicht revisionssicher!", "SIMULATION - not persistent or tamper-proof!") + `\n${JSON.stringify(data.events, null, 2)}`;
  } catch (error) {
    auditResult.textContent = t("Fehler: ", "Error: ") + (error instanceof Error ? error.message : t("Audit nicht verfuegbar.", "Audit unavailable."));
  } finally {
    refreshButton.disabled = false;
  }
}

refreshButton.addEventListener("click", refreshAudit);
refreshAudit();
