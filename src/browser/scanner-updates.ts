import { translate as t, translateServiceMessage } from "../i18n.js";
import { scannerNames, scannerStatusSchema, scannerLatestSchema, scannerUpdatePending, newerScannerVersion,
  type ScannerLatest, type ScannerStatus, type ScannerUpdateRequest, type ScannerOperationView } from "../scanner-models.js";

export function attachScannerUpdates(call: (path: string, options?: RequestInit, display?: boolean) => Promise<unknown>) {
  function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
    const node = document.getElementById(id);
    if (!(node instanceof type)) throw new Error(t(`Scanner-Element fehlt: ${id}`, `Scanner element missing: ${id}`));
    return node;
  }
  const button = (id: string) => element(id, HTMLButtonElement);
  const message = element("admin-scanners-message", HTMLParagraphElement);
  const dialog = element("admin-scanners-dialog", HTMLDialogElement);
  const confirmText = element("admin-scanners-confirm-text", HTMLParagraphElement);
  const reload = button("admin-scanners-reload"), resolve = button("admin-scanners-resolve"), confirm = button("admin-scanners-confirm");
  const rows = scannerNames.map(scanner => ({
    scanner, current: element(`admin-scanner-${scanner}-current`, HTMLTableCellElement),
    latest: element(`admin-scanner-${scanner}-latest`, HTMLTableCellElement),
    check: button(`admin-scanner-${scanner}-check`), update: button(`admin-scanner-${scanner}-update`),
    message: element(`admin-scanner-${scanner}-message`, HTMLParagraphElement),
    release: undefined as ScannerLatest | undefined, busy: false,
  }));
  let authorized = false, enabled = false, loading = false, mutating = false, generation = 0;
  let status: ScannerStatus | undefined;
  let timer: number | undefined;
  let draft: ScannerUpdateRequest | { id: string; confirmed: true } | undefined;
  const requests = new Set<AbortController>();
  const errorText = (error: unknown) => error instanceof Error ? translateServiceMessage(error.message) : t("Scanner-Anfrage fehlgeschlagen.", "Scanner request failed.");
  const pending = () => !!status?.operation && scannerUpdatePending(status.operation.phase);
  const phaseLabel = (phase: ScannerOperationView["phase"]) => ({
    queued: t("Update vorgemerkt", "Update queued"),
    starting: t("Image-Build wird angefordert", "Requesting image build"),
    building: t("Image wird gebaut und Scanner werden geprüft", "Building image and verifying scanners"),
    activating: t("Worker wird aktiviert und eine neue Ausführung wird geprüft", "Activating worker and verifying a new execution"),
    rollingBack: t("Bisheriges Image wird wiederhergestellt", "Restoring previous image"),
    completed: t("Update erfolgreich abgeschlossen", "Update completed successfully"),
    failed: t("Update nicht abgeschlossen", "Update did not complete"),
    unconfirmed: t("Update-Status unbestätigt – Azure-Status prüfen", "Update status unconfirmed — check Azure"),
  })[phase];
  function render() {
    for (const row of rows) {
      row.current.textContent = status?.current?.[row.scanner] ?? t("Nicht bestätigt", "Unconfirmed");
      const current = status?.current?.[row.scanner];
      const newer = !!current && !!row.release && newerScannerVersion(row.release.version, current);
      row.check.disabled = !authorized || !enabled || row.busy || mutating;
      row.update.hidden = !newer;
      row.update.disabled = !authorized || !enabled || !status?.canUpdate || !newer || pending() || row.busy || mutating || loading;
      row.update.title = status?.reason ? translateServiceMessage(status.reason) : "";
    }
    reload.disabled = !authorized || !enabled || loading || mutating;
    resolve.hidden = status?.operation?.phase !== "unconfirmed";
    resolve.disabled = !authorized || !enabled || loading || mutating || resolve.hidden;
    confirm.disabled = !authorized || !enabled || !draft || mutating || loading;
    button("admin-scanners-cancel").disabled = !authorized || mutating;
  }
  function showStatus() {
    const operation = status?.operation;
    message.textContent = [status?.reason ? translateServiceMessage(status.reason) : "",
      operation ? `${operation.scanner} ${operation.from} → ${operation.to}: ${phaseLabel(operation.phase)}.${operation.message ? ` ${translateServiceMessage(operation.message)}` : ""} ${t("Vorgangs-ID", "Operation ID")}: ${operation.id}` : ""].filter(Boolean).join(" ");
  }
  function schedule() {
    if (timer !== undefined) window.clearTimeout(timer);
    timer = undefined;
    if (authorized && pending()) {
      timer = window.setTimeout(() => { void load(); }, status?.operation?.phase === "unconfirmed" ? 30000 : 15000);
    }
  }
  async function request(path: string, options: RequestInit = {}) {
    const controller = new AbortController(); requests.add(controller);
    try { return await call(path, { ...options, signal: controller.signal }, false); }
    finally { requests.delete(controller); }
  }
  async function load() {
    if (!authorized || loading || mutating) return;
    const stamp = generation; loading = true; render();
    const wasPending = pending();
    try {
      const loaded = scannerStatusSchema.parse(await request("/api/admin/scanners"));
      if (stamp !== generation || !authorized) return;
      status = loaded; showStatus();
    } catch (error) {
      if (stamp !== generation || !authorized) return;
      status = undefined; message.textContent = errorText(error);
      if (wasPending) timer = window.setTimeout(() => { void load(); }, 15000);
    } finally {
      if (stamp === generation && authorized) {
        loading = false; render();
        if (status) schedule();
      }
    }
  }
  for (const row of rows) {
    row.check.onclick = () => {
      if (row.check.disabled || !authorized || !enabled) return;
      const stamp = generation; row.busy = true; row.release = undefined; row.latest.textContent = t("Wird geprüft …", "Checking …");
      row.message.textContent = ""; render();
      void (async () => {
        try {
          const release = scannerLatestSchema.parse(await request(`/api/admin/scanners/${row.scanner}/latest`));
          if (stamp !== generation || !authorized) return;
          if (release.scanner !== row.scanner) throw new Error(t("Scanner-Antwort passt nicht zur Anfrage.", "Scanner response does not match the request."));
          row.release = release; row.latest.textContent = release.version;
          row.latest.title = t(`Geprüft am ${release.checkedAt}`, `Checked at ${release.checkedAt}`);
          const current = status?.current?.[row.scanner];
          if (current && !newerScannerVersion(release.version, current)) row.message.textContent = t("Bereits aktuell.", "Already up to date.");
        } catch (error) {
          if (stamp === generation && authorized) {
            row.latest.textContent = t("Nicht bestätigt", "Unconfirmed"); row.message.textContent = errorText(error);
          }
        } finally { if (stamp === generation) { row.busy = false; render(); } }
      })();
    };
    row.update.onclick = () => {
      if (row.update.disabled || !row.release || !status?.current || !status.image || !authorized || !enabled) return;
      draft = { scanner: row.scanner, version: row.release.version, currentVersion: status.current[row.scanner], expectedImage: status.image, confirmed: true };
      confirmText.textContent = t(`${row.scanner} von ${draft.currentVersion} auf ${draft.version} aktualisieren? Azure baut und prüft dafür ein neues Image; Build- und Speicherkosten fallen an. Bestehende Berichte und laufende Analysen behalten ihre Scanner-Version. Neue Check-ins können während der Aktivierung vorübergehend gesperrt sein. Der Vorgang läuft nach dem Schließen der Seite weiter.`,
        `Update ${row.scanner} from ${draft.currentVersion} to ${draft.version}? Azure will build and verify a new image; build and storage charges apply. Existing reports and running analyses retain their scanner version. New check-ins may be temporarily unavailable during activation. The operation continues after you close this page.`);
      render(); dialog.showModal();
    };
  }
  reload.onclick = () => { if (!reload.disabled) void load(); };
  resolve.onclick = () => {
    if (resolve.disabled || !status?.operation || !authorized || !enabled) return;
    draft = { id: status.operation.id, confirmed: true };
    confirmText.textContent = t("Nur bestätigen, wenn du den Build- und Worker-Status im Azure-Portal geprüft hast. Das bisherige Image muss unverändert aktiv sein. Ein eventuell noch laufender Build wird nicht abgebrochen, verursacht weiter Kosten und wird von diesem Vorgang nicht mehr aktiviert. Anschließend ist ein neuer, erneut kostenpflichtiger Versuch möglich.",
      "Confirm only after checking the build and worker status in the Azure portal. The previous image must still be active and unchanged. Any running build is not cancelled, continues to incur costs, and will no longer be activated by this operation. A new attempt, with additional costs, will then be possible.");
    render(); dialog.showModal();
  };
  button("admin-scanners-cancel").onclick = () => { if (!mutating) { dialog.close(); draft = undefined; render(); } };
  dialog.addEventListener("cancel", event => { if (mutating) event.preventDefault(); else { draft = undefined; render(); } });
  confirm.onclick = () => {
    if (confirm.disabled || !draft || !authorized || !enabled) return;
    const input = draft, stamp = generation; mutating = true; render();
    void (async () => {
      try {
        const loaded = scannerStatusSchema.parse(await request(`/api/admin/scanners/${"scanner" in input ? "update" : "resolve"}`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
        }));
        if (stamp !== generation || !authorized) return;
        status = loaded; showStatus();
      } catch (error) {
        if (stamp === generation && authorized) {
          status = undefined;
          message.textContent = t(`Vorgang nicht bestätigt. Status neu laden, nicht blind wiederholen. ${errorText(error)}`,
            `Operation unconfirmed. Refresh status; do not retry blindly. ${errorText(error)}`);
        }
      } finally {
        if (stamp === generation && authorized) {
          mutating = false; draft = undefined; dialog.close(); render(); schedule();
        }
      }
    })();
  };
  return {
    setEnabled(value: boolean) { enabled = value; render(); },
    setAuthorized(value: boolean) {
      if (authorized === value) return;
      authorized = value; generation++;
      for (const controller of requests) controller.abort();
      requests.clear();
      if (timer !== undefined) window.clearTimeout(timer);
      timer = undefined; status = undefined; draft = undefined; loading = mutating = false; dialog.close();
      message.textContent = "";
      for (const row of rows) {
        row.busy = false; row.release = undefined; row.latest.textContent = t("Noch nicht geprüft", "Not checked yet"); row.message.textContent = "";
      }
      render();
      if (value) void load();
    },
  };
}
