import { z } from "zod";
import { releaseViewSchema, type ReleaseView } from "../release-models.js";
import { renderAuditAnalysis, riskLabel } from "./audit-results.js";
import { approvalAuditView, type AuditPhase } from "./approval-audit.js";
import { translate as t, browserLocale, translateServiceMessage } from "../i18n.js";

type Call = (path: string, options?: RequestInit, display?: boolean) => Promise<unknown>;
const listItemSchema = z.object({ id: z.uuid(), filename: z.string().min(1), submittedAt: z.iso.datetime(), release: releaseViewSchema });
type ListItem = z.infer<typeof listItemSchema>;
function releaseLabel(release: ReleaseView): string {
  const states: Record<ReleaseView["state"], string> = {
    AWAITING_ANALYSIS: t("Analyse ausstehend", "Analysis pending"), AWAITING_APPROVAL: t("Freigabe ausstehend", "Approval pending"),
    QUEUED: t("Signierung vorgemerkt", "Signing queued"), SIGNING: t("Wird signiert", "Signing in progress"), SIGNED: t("Signiert", "Signed"),
    DENIED: t("Abgelehnt", "Denied"), FAILED: t("Signierung fehlgeschlagen", "Signing failed"), UNCERTAIN: t("Nicht bestaetigt", "Unconfirmed"),
  };
  if (release.state === "UNCERTAIN") return states.UNCERTAIN;
  if (release.state === "AWAITING_APPROVAL" && release.incompleteAnalysis?.length) return t(`${states.AWAITING_APPROVAL} – Analyse unvollstaendig`, `${states.AWAITING_APPROVAL} – Analysis incomplete`);
  return release.decision === "APPROVE"
    ? `${release.mode === "AUTOMATIC" ? t("Automatisch genehmigt", "Automatically approved") : t("Genehmigt", "Approved")} / ${states[release.state]}`
    : release.state === "QUEUED" ? t("Automatische Freigabe ausstehend", "Automatic approval pending") : states[release.state];
}
export function attachApprovals(call: Call, refreshIdentity: () => Promise<void>) {
  const host = document.getElementById("approval-console");
  let authorized = false;
  let generation = 0;
  let busy = false;
  let token: string | null = null;
  let selected: { id: string; sourceSha256: string; evidenceSha256: string; incompleteAnalysis: string[] } | undefined;
  if (!host) return { role: "Approver" as const, setAuthorized(_value: boolean) {} };
  const readOnly = host.dataset.mode === "audit";
  const role = readOnly ? "Audit.Reader" as const : "Approver" as const;
  const listPath = readOnly ? "/api/audit/submissions" : "/api/approvals";
  const list = host.querySelector<HTMLSelectElement>("#approval-selection")!;
  const items = new Map<string, ListItem>();
  const results = host.querySelector<HTMLElement>("#approval-results")!;
  const message = host.querySelector<HTMLElement>("#approval-message")!;
  const auditPanel = host.querySelector<HTMLElement>("#approval-audit")!;
  const auditEvents = host.querySelector<HTMLOListElement>("#approval-audit-events")!;
  const auditRaw = host.querySelector<HTMLPreElement>("#approval-audit-raw")!;
  const comment = host.querySelector<HTMLTextAreaElement>("#approval-comment");
  const refresh = host.querySelector<HTMLButtonElement>("#approval-refresh")!;
  const more = host.querySelector<HTMLButtonElement>("#approval-more")!;
  const approve = host.querySelector<HTMLButtonElement>("#approval-approve");
  const deny = host.querySelector<HTMLButtonElement>("#approval-deny");
  const warning = document.getElementById("approval-warning");
  const searchForm = host.querySelector<HTMLFormElement>("#approval-search");
  const searchInput = host.querySelector<HTMLInputElement>("#approval-search-input");
  const searchSubmit = host.querySelector<HTMLButtonElement>("#approval-search-submit");
  const searchReset = host.querySelector<HTMLButtonElement>("#approval-search-reset");
  const resultsTitle = host.querySelector<HTMLElement>("#approval-results-title");
  const technical = host.querySelector<HTMLElement>("#approval-technical");
  let search = "";
  const stageNames: Record<string, string> = {
    staticAnalysis: t("Statische Analyse (PSScriptAnalyzer bzw. Semgrep)", "Static analysis (PSScriptAnalyzer or Semgrep)"), secretScan: t("Secret-Scan (Gitleaks)", "Secret scan (Gitleaks)"),
    securityAssessment: t("KI-Sicherheitsbewertung", "AI security assessment"),
  };
  function confirmIncomplete(stages: string[]): Promise<boolean> {
    if (!(warning instanceof HTMLDialogElement)) return Promise.resolve(false);
    const dialog = warning;
    dialog.querySelector("#approval-warning-text")!.textContent =
      t(`Folgende Analyse wurde durch einen Fehler abgebrochen: ${stages.map(stage => stageNames[stage] ?? stage).join(", ")}. `
        + "Soll die Freigabe mit Signierung trotzdem erfolgen?",
        `The following analysis was interrupted by an error: ${stages.map(stage => stageNames[stage] ?? stage).join(", ")}. `
        + "Should approval and signing proceed anyway?");
    return new Promise(resolve => {
      const finish = (value: boolean) => { dialog.onclose = null; if (dialog.open) dialog.close(); resolve(value); };
      dialog.querySelector<HTMLButtonElement>("#approval-warning-cancel")!.onclick = () => finish(false);
      dialog.querySelector<HTMLButtonElement>("#approval-warning-continue")!.onclick = () => finish(true);
      dialog.onclose = () => finish(false);
      dialog.showModal();
      dialog.querySelector<HTMLButtonElement>("#approval-warning-cancel")!.focus();
    });
  }
  function controls() {
    refresh.disabled = !authorized || busy; more.disabled = !authorized || busy || !token; more.hidden = !token;
    const blocked = !authorized || busy || !selected || !comment?.value.trim();
    if (approve) approve.disabled = blocked;
    if (deny) deny.disabled = blocked;
    if (comment) comment.disabled = !authorized || busy || !selected;
    list.disabled = !authorized || busy || !items.size;
    if (searchInput) searchInput.disabled = !authorized || busy;
    if (searchSubmit) searchSubmit.disabled = !authorized || busy || !searchInput?.value.trim();
    if (searchReset) searchReset.disabled = !authorized || busy || !search;
  }
  function renderList() {
    const current = list.value;
    const placeholder = document.createElement("option");
    placeholder.value = ""; placeholder.textContent = t("Check-in auswaehlen", "Select a check-in"); placeholder.disabled = true;
    list.replaceChildren(placeholder);
    for (const item of [...items.values()].sort((a, b) => b.submittedAt.localeCompare(a.submittedAt) || a.id.localeCompare(b.id))) {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = `${new Date(item.submittedAt).toLocaleString(browserLocale())} — ${item.filename} — ${releaseLabel(item.release)} (${item.id})`;
      list.append(option);
    }
    list.value = items.has(current) ? current : "";
  }
  function clearSelection() {
    selected = undefined; results.replaceChildren(); auditEvents.replaceChildren(); auditRaw.textContent = "";
    auditPanel.hidden = true; if (resultsTitle) resultsTitle.hidden = true; if (technical) technical.hidden = true;
    if (comment) comment.value = ""; controls();
  }
  function fail(error: unknown) { message.textContent = error instanceof Error ? translateServiceMessage(error.message) : t("Freigabevorgang fehlgeschlagen.", "Approval operation failed."); }
  async function load(reset: boolean) {
    if (!authorized || busy) return;
    const version = generation;
    let autoOpen: string | undefined;
    busy = true; controls();
    try {
      if (reset) { items.clear(); token = null; list.value = ""; renderList(); clearSelection(); }
      const query = new URLSearchParams();
      if (token) query.set("continuationToken", token);
      if (search) query.set("q", search);
      const data = z.object({ items: z.array(listItemSchema).max(100),
        continuationToken: z.string().min(1).max(8192).nullable() }).parse(await call(`${listPath}${query.size ? `?${query}` : ""}`, {}, false));
      if (!authorized || version !== generation) return;
      if (token && data.continuationToken === token) throw new Error(t("Listenfortsetzung ist zyklisch.", "List continuation is cyclic."));
      token = data.continuationToken;
      for (const item of data.items) items.set(item.id, item);
      renderList();
      const noun = search ? t(`Treffer für „${search}“`, `matches for “${search}”`) : readOnly ? "Check-ins" : t("ausstehende Freigaben", "pending approvals");
      message.textContent = token ? t(`${items.size} ${noun} geladen; weitere Eintraege sind verfuegbar.`, `${items.size} ${noun} loaded; more entries are available.`)
        : items.size ? t(`Alle ${items.size} ${noun} geladen. Eintrag waehlen.`, `All ${items.size} ${noun} loaded. Select an entry.`)
        : search ? t(`Keine Datei gefunden, die „${search}“ enthaelt.`, `No file containing “${search}” was found.`)
        : readOnly ? t("Noch keine Check-ins vorhanden.", "No check-ins yet.") : t("Keine ausstehenden Freigaben.", "No pending approvals.");
      if (reset && search && items.size === 1 && !token) {
        autoOpen = [...items.keys()][0];
        if (autoOpen) list.value = autoOpen;
      }
    } catch (error) { if (version === generation) fail(error); }
    finally { busy = false; controls(); }
    if (autoOpen) await open(autoOpen);
  }
  function auditItem(entry: ReturnType<typeof approvalAuditView>["entries"][number]): HTMLLIElement {
    const item = document.createElement("li");
    item.className = "audit-entry";
    item.dataset.kind = entry.kind;
    const header = document.createElement("div");
    header.className = "audit-entry-header";
    const title = document.createElement("h4");
    title.textContent = entry.action;
    const time = document.createElement("time");
    time.dateTime = entry.occurredAt;
    time.textContent = readOnly ? `${entry.timeLabel} (${entry.elapsed})` : entry.dateLabel;
    header.append(title, time);
    const summary = document.createElement("p");
    summary.textContent = entry.summary;
    const actor = document.createElement("p");
    actor.className = "audit-entry-actor";
    actor.textContent = t(`Ausgeführt von: ${entry.actor}`, `Performed by: ${entry.actor}`);
    item.append(header, summary, actor);
    if (entry.details.length) {
      const details = document.createElement("ul");
      details.className = "audit-entry-details";
      for (const detail of entry.details) {
        const line = document.createElement("li");
        line.textContent = detail;
        details.append(line);
      }
      item.append(details);
    }
    return item;
  }
  function renderAudit(entries: ReturnType<typeof approvalAuditView>["entries"]) {
    auditEvents.replaceChildren();
    if (!readOnly) for (const entry of entries) auditEvents.append(auditItem(entry));
    else {
      // Auditor view: one collapsible group per process phase to keep long trails compact.
      const groups: { phase: AuditPhase; entries: typeof entries }[] = [];
      const phaseLabels: Record<AuditPhase, string> = {
        "Check-in": "Check-in", Analyse: t("Analyse", "Analysis"), Freigabe: t("Freigabe", "Approval"),
        Signierung: t("Signierung", "Signing"), Download: "Download",
      };
      for (const entry of entries) {
        const last = groups.at(-1);
        if (last?.phase === entry.phase) last.entries.push(entry); else groups.push({ phase: entry.phase, entries: [entry] });
      }
      const clock = (label: string) => label.split(", ").at(-1) ?? label;
      for (const group of groups) {
        const container = document.createElement("li");
        container.className = "audit-phase-group";
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        const warning = group.entries.some(entry => entry.kind === "warning");
        summary.dataset.kind = warning ? "warning" : group.entries.at(-1)?.kind ?? "info";
        const name = document.createElement("strong");
        name.textContent = phaseLabels[group.phase];
        const meta = document.createElement("span");
        meta.className = "audit-phase-meta";
        const first = group.entries[0]!, last = group.entries.at(-1)!;
        meta.textContent = `${group.entries.length} ${group.entries.length === 1 ? t("Schritt", "step") : t("Schritte", "steps")} · ${clock(first.timeLabel)}${
          clock(last.timeLabel) === clock(first.timeLabel) ? "" : t(` bis ${clock(last.timeLabel)}`, ` to ${clock(last.timeLabel)}`)} · ${warning ? t("mit Fehler oder Ablehnung", "with error or denial") : last.action}`;
        summary.append(name, meta);
        const steps = document.createElement("ol");
        steps.className = "audit-timeline";
        for (const entry of group.entries) steps.append(auditItem(entry));
        details.append(summary, steps);
        container.append(details);
        auditEvents.append(container);
      }
    }
    if (!entries.length) {
      const empty = document.createElement("li");
      empty.className = "audit-empty";
      empty.textContent = t("Für dieses Check-in liegen noch keine Audit-Ereignisse vor.", "No audit events are available for this check-in yet.");
      auditEvents.append(empty);
    }
  }
  async function open(id: string) {
    if (!authorized || busy) return;
    const version = generation;
    clearSelection(); busy = true; controls();
    try {
      const data = await call(`/api/submissions/${id}`, {}, false);
      if (!authorized || version !== generation) return;
      const parsed = z.object({ release: releaseViewSchema }).parse(data);
      renderAuditAnalysis(results, data, { groupPssaByLine: true });
      const events = await call(`/api/approvals/${id}/audit`, {}, false);
      if (!authorized || version !== generation) return;
      const auditView = approvalAuditView(events);
      renderAudit(auditView.entries);
      auditRaw.textContent = auditView.rawJson;
      auditPanel.hidden = false;
      if (resultsTitle) resultsTitle.hidden = false;
      if (technical) technical.hidden = false;
      const item = items.get(id);
      if (item) { items.set(id, { ...item, release: parsed.release }); renderList(); }
      message.textContent = `${parsed.release.risk === undefined ? (parsed.release.incompleteAnalysis ? t("Analyse unvollstaendig", "Analysis incomplete") : t("Nicht bewertet", "Not assessed")) : riskLabel(parsed.release.risk)} — ${releaseLabel(parsed.release)}`;
      if (!readOnly && parsed.release.state === "AWAITING_APPROVAL" && parsed.release.evidenceSha256) {
        selected = { id, sourceSha256: parsed.release.sourceSha256, evidenceSha256: parsed.release.evidenceSha256,
          incompleteAnalysis: parsed.release.incompleteAnalysis ?? [] };
        if (selected.incompleteAnalysis.length) {
          message.textContent += t(" — Warnung: Mindestens eine Analyse wurde durch einen Fehler abgebrochen.", " — Warning: At least one analysis was interrupted by an error.");
        }
      }
    } catch (error) { if (version === generation) { clearSelection(); fail(error); } }
    finally { busy = false; controls(); }
  }
  async function decide(action: "APPROVE" | "DENY") {
    if (!authorized || busy || !selected || readOnly || !comment) return;
    const choice = selected;
    const reason = comment.value.trim();
    const acknowledge = action === "APPROVE" && choice.incompleteAnalysis.length > 0;
    if (acknowledge && !await confirmIncomplete(choice.incompleteAnalysis)) {
      message.textContent = t("Approval abgebrochen. Es wurde keine Entscheidung gespeichert.", "Approval cancelled. No decision was stored.");
      return;
    }
    try { await refreshIdentity(); } catch (error) { fail(error); return; }
    if (!authorized || !selected || choice.id !== selected.id) return;
    const version = generation;
    let refreshAudit = false;
    busy = true; controls();
    try {
      z.object({ release: releaseViewSchema }).parse(await call(`/api/approvals/${choice.id}`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, sourceSha256: choice.sourceSha256, evidenceSha256: choice.evidenceSha256, comment: reason,
          ...(acknowledge ? { acknowledgeIncompleteAnalysis: true } : {}) }),
      }, false));
      if (version !== generation) return;
      items.delete(choice.id);
      renderList();
      clearSelection();
      refreshAudit = true;
      message.textContent = action === "DENY" ? t("Deny wurde dauerhaft auditiert.", "Denial was permanently audited.") : t("Approval wurde auditiert; Signierung ist beauftragt.", "Approval was audited; signing has been requested.");
    } catch (error) { if (version === generation) fail(error); }
    finally {
      busy = false; controls();
      if (refreshAudit && version === generation) void open(choice.id);
    }
  }
  refresh.onclick = () => { void load(true); }; more.onclick = () => { void load(false); };
  list.onchange = () => { if (items.has(list.value)) void open(list.value); else clearSelection(); };
  if (approve) approve.onclick = () => { void decide("APPROVE"); };
  if (deny) deny.onclick = () => { void decide("DENY"); };
  comment?.addEventListener("input", controls);
  searchInput?.addEventListener("input", controls);
  if (searchForm && searchInput) searchForm.onsubmit = event => {
    event.preventDefault();
    const value = searchInput.value.trim();
    if (!value) return;
    search = value; generation++; void load(true);
  };
  if (searchReset && searchInput) searchReset.onclick = () => { search = ""; searchInput.value = ""; generation++; void load(true); };
  return { role, setAuthorized(value: boolean) {
    if (authorized !== value) {
      authorized = value; generation++;
      if (!authorized) {
        items.clear(); list.value = ""; renderList(); token = null; clearSelection();
        message.textContent = readOnly ? t("Auditor-Berechtigung nicht bestaetigt.", "Auditor permission unconfirmed.") : t("Approver-Berechtigung nicht bestaetigt.", "Approver permission unconfirmed.");
      }
      else { void load(true); }
    }
    controls();
  } };
}
