import { translate as t, translateServiceMessage } from "../i18n.js";
import { workerOperationPending, workerSettingsRequestSchema, workerSettingsViewSchema,
  type WorkerSettingsRequest, type WorkerSettingsView, type WorkerOperationView } from "../worker-settings-models.js";

export function attachWorkerSettings(call: (path: string, options?: RequestInit, display?: boolean) => Promise<unknown>) {
  function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
    const node = document.getElementById(id);
    if (!(node instanceof type)) throw new Error(t(`Worker-Element fehlt: ${id}`, `Worker element missing: ${id}`));
    return node;
  }
  const form = element("admin-workers-form", HTMLFormElement);
  const scheduled = element("admin-workers-schedule", HTMLInputElement), event = element("admin-workers-event", HTMLInputElement);
  const interval60 = element("admin-workers-interval-60", HTMLInputElement), interval120 = element("admin-workers-interval-120", HTMLInputElement);
  const save = element("admin-workers-save", HTMLButtonElement), reload = element("admin-workers-reload", HTMLButtonElement);
  const current = element("admin-workers-current", HTMLParagraphElement), message = element("admin-workers-message", HTMLParagraphElement);
  const dialog = element("admin-workers-dialog", HTMLDialogElement), confirm = element("admin-workers-confirm", HTMLButtonElement);
  const cancel = element("admin-workers-cancel", HTMLButtonElement);
  const helpDialogs = (["schedule", "event"] as const).map(mode => {
    const button = element(`admin-workers-${mode}-info`, HTMLButtonElement);
    const dialog = element(`admin-workers-${mode}-help`, HTMLDialogElement);
    button.onclick = () => { dialog.showModal(); };
    dialog.addEventListener("keydown", event => {
      if (event.key === "Escape") { event.preventDefault(); dialog.close(); }
    });
    return { button, dialog };
  });
  let authorized = false, enabled = false, loading = false, mutating = false, dirty = false, generation = 0;
  let status: WorkerSettingsView | undefined, draft: WorkerSettingsRequest | undefined;
  let timer: number | undefined;
  const requests = new Set<AbortController>();
  const pending = () => workerOperationPending(status?.operation) && !status?.operation?.blocked;
  const label = (phase: WorkerOperationView["phase"]) => ({
    pausing: t("Worker-Starts werden pausiert", "Pausing worker starts"),
    draining: t("Laufende Worker und Webanfragen werden abgeschlossen", "Waiting for running workers and web requests"),
    preparing: t("Outbox, Queues und Rechte werden vorbereitet", "Preparing outbox, queues and permissions"),
    adopting: t("Wartende Aufträge werden übernommen", "Adopting pending work"),
    configuring: t("Worker-Einstellungen werden angewendet", "Applying worker settings"),
    verifying: t("Gespeicherte Azure-Konfiguration wird geprüft", "Verifying saved Azure configuration"),
    completed: t("Einstellungen gespeichert und Azure-Konfiguration bestätigt", "Settings saved and Azure configuration verified"),
  })[phase];
  const errorText = (error: unknown) => error instanceof Error ? translateServiceMessage(error.message)
    : t("Worker-Anfrage fehlgeschlagen.", "Worker request failed.");
  function input() {
    return workerSettingsRequestSchema.safeParse({
      mode: scheduled.checked ? "schedule" : event.checked ? "event" : undefined,
      intervalSeconds: interval60.checked ? 60 : interval120.checked ? 120 : undefined,
      revision: status?.revision, confirmed: true,
    });
  }
  function render() {
    const editable = authorized && enabled && !!status?.canChange && !loading && !mutating && !pending();
    scheduled.disabled = event.disabled = !editable;
    interval60.disabled = interval120.disabled = !editable || !scheduled.checked;
    for (const help of helpDialogs) help.button.disabled = !authorized;
    save.disabled = !editable || !input().success || !dirty && !status?.operation?.blocked;
    reload.disabled = !authorized || !enabled || loading || mutating;
    confirm.disabled = !authorized || !enabled || mutating || !draft;
    cancel.disabled = mutating;
  }
  function show() {
    const selected = status?.current;
    current.textContent = !selected ? t("Aktueller Startmodus nicht einheitlich bestätigt.", "Current start mode is not consistently verified.")
      : selected.mode === "event" ? t("Aktuell: Ereignisgesteuert", "Current: Event-driven")
        : t(`Aktuell: Zeitgesteuert, alle ${selected.intervalSeconds} Sekunden`, `Current: Scheduled, every ${selected.intervalSeconds} seconds`);
    const operation = status?.operation;
    message.textContent = [status?.reason ? translateServiceMessage(status.reason) : "",
      status && !status.signerEnabled ? t("Der Signer bleibt deaktiviert.", "The signer remains disabled.") : "",
      operation ? `${label(operation.phase)}.${operation.blocked ? ` ${t("Nicht abgeschlossen. Ursache prüfen und erneut speichern; alternativ Zeitgesteuert zum kontrollierten Rückweg wählen.",
        "Not completed. Check the cause and save again; alternatively choose Scheduled for a controlled recovery.")}` : ""}${operation.message ? ` ${translateServiceMessage(operation.message)}` : ""}` : "",
    ].filter(Boolean).join(" ");
    const displayed = pending() ? operation?.target : selected;
    if (!dirty || pending()) {
      scheduled.checked = displayed?.mode === "schedule"; event.checked = displayed?.mode === "event";
      interval60.checked = !displayed || displayed.intervalSeconds === 60;
      interval120.checked = displayed?.intervalSeconds === 120;
    }
    render();
  }
  async function request(options?: RequestInit) {
    const controller = new AbortController(); requests.add(controller);
    try { return await call("/api/admin/worker-settings", { ...options, signal: controller.signal }, false); }
    finally { requests.delete(controller); }
  }
  function schedule(retry = false) {
    if (timer !== undefined) window.clearTimeout(timer);
    timer = undefined;
    if (authorized && (pending() || retry)) timer = window.setTimeout(() => { void load(); }, 5000);
  }
  async function load() {
    if (!authorized || loading || mutating) return;
    const stamp = generation, wasPending = pending(); loading = true; render();
    let failed = false;
    try {
      const loaded = workerSettingsViewSchema.parse(await request());
      if (stamp !== generation || !authorized) return;
      if (status?.operation && pending() && loaded.operation?.phase === "completed") dirty = false;
      status = loaded; show();
    } catch (error) {
      if (stamp !== generation || !authorized) return;
      status = undefined; failed = true; message.textContent = errorText(error);
    } finally {
      if (stamp === generation && authorized) { loading = false; render(); schedule(failed && wasPending); }
    }
  }
  for (const control of [scheduled, event, interval60, interval120]) {
    control.addEventListener("input", () => { dirty = true; render(); });
  }
  reload.onclick = () => { if (!reload.disabled) void load(); };
  form.onsubmit = submit => {
    submit.preventDefault();
    const parsed = input();
    if (save.disabled || !parsed.success) return;
    draft = parsed.data; render(); dialog.showModal();
  };
  cancel.onclick = () => { if (!mutating) { dialog.close(); draft = undefined; render(); } };
  dialog.addEventListener("cancel", event => { if (mutating) event.preventDefault(); else { draft = undefined; render(); } });
  confirm.onclick = () => {
    if (confirm.disabled || !draft) return;
    const value = draft, stamp = generation;
    mutating = true; render();
    void (async () => {
      let failed = false;
      try {
        const loaded = workerSettingsViewSchema.parse(await request({
          method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(value),
        }));
        if (stamp !== generation || !authorized) return;
        status = loaded; dirty = false; show();
      } catch (error) {
        if (stamp !== generation || !authorized) return;
        status = undefined; failed = true;
        message.textContent = t(`Speichern nicht bestätigt. Der Status wird neu geladen; nicht blind erneut speichern. ${errorText(error)}`,
          `Save unconfirmed. Status will reload; do not save again blindly. ${errorText(error)}`);
      } finally {
        if (stamp === generation && authorized) {
          mutating = false; draft = undefined; dialog.close(); render(); schedule(failed);
        }
      }
    })();
  };
  return {
    setEnabled(value: boolean) { enabled = value; render(); },
    setAuthorized(value: boolean) {
      if (value === authorized) return;
      authorized = value; generation++;
      for (const request of requests) request.abort();
      requests.clear(); if (timer !== undefined) window.clearTimeout(timer); timer = undefined;
      status = undefined; draft = undefined; dirty = loading = mutating = false; dialog.close();
      for (const help of helpDialogs) help.dialog.close();
      scheduled.checked = event.checked = interval120.checked = false; interval60.checked = true;
      current.textContent = t("Nicht bestätigt", "Unconfirmed"); message.textContent = ""; render();
      if (value) void load();
    },
  };
}
