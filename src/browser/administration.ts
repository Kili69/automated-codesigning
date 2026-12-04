import { z } from "zod";
import { translate as t, translateServiceMessage } from "../i18n.js";
import { accessViewSchema, certificateListSchema, certificateRequestSchema, certificateNameSchema, certificateReferenceSchema, groupSchema, csrViewSchema,
  certificateRequestAcceptedSchema, certificateDeletedSchema, certificateViewSchema, timestampUrlSchema,
  analysisDeploymentSchema, analysisModelsSchema, analysisModelDeploymentResultSchema, groupSearchSchema, auditRetentionSchema,
  auditRetentionActivationSchema, type AuditRetention, type AnalysisModels, type AccessView, type AccessGroups } from "../admin-models.js";
import { attachTabs } from "./tabs.js";
import { attachScannerUpdates } from "./scanner-updates.js";
import { attachOperationalLogs } from "./operational-logs.js";
import { attachWorkerSettings } from "./worker-settings.js";
import { automaticSigningModes, resolveAutomaticSigningMode, type AutomaticSigningMode } from "../risk-levels.js";
import { emailDraftSchema, emailMode, emailSettingsRequestSchema, emailTestRequestSchema, emailTestStatusSchema, exchangeSetupStatusSchema, type EmailDraft, type EmailTestStatus, type ExchangeSetupStatus } from "../email-models.js";

export function attachAdministration(call: (path: string, options?: RequestInit, display?: boolean) => Promise<unknown>,
  refreshIdentity: () => Promise<void>) {
  const root = document.getElementById("admin-management");
  if (!root) return { setAuthorized(_value: boolean) {} };
  const scanners = attachScannerUpdates(call);
  const operations = attachOperationalLogs(call);
  const workers = attachWorkerSettings(call);
  function element<T extends HTMLElement>(id: string, type: { new(): T }): T {
    const node = document.getElementById(id);
    if (!(node instanceof type)) throw new Error(t(`Administrationselement fehlt: ${id}`, `Administration element missing: ${id}`));
    return node;
  }
  const accessMessage = element("admin-access-message", HTMLParagraphElement);
  const automaticSigning = element("admin-automatic-signing", HTMLInputElement);
  const signingCurrent = element("admin-signing-current", HTMLOutputElement);
  const signingDescription = element("admin-signing-description", HTMLParagraphElement);
  const signingOptions = automaticSigningModes.map(mode => {
    const node = element(`admin-signing-option-${mode}`, HTMLSpanElement);
    const label = node.textContent?.trim();
    const description = node.dataset.description;
    if (!label || !description) throw new Error(t("Freigaberegelbeschreibung fehlt.", "Approval rule description missing."));
    return { mode, label, description };
  });
  const signingMessage = element("admin-signing-message", HTMLParagraphElement);
  const timestampInput = element("admin-timestamp-url", HTMLInputElement);
  const timestampMessage = element("admin-timestamp-message", HTMLParagraphElement);
  const modelSelect = element("admin-model-deployment", HTMLSelectElement);
  const modelCapacity = element("admin-model-capacity", HTMLInputElement);
  const modelMessage = element("admin-model-message", HTMLParagraphElement);
  const certMessage = element("admin-cert-message", HTMLParagraphElement);
  const certRows = element("admin-cert-rows", HTMLTableSectionElement);
  const pfxForm = element("admin-pfx-form", HTMLFormElement);
  const pfxDialog = element("admin-pfx-dialog", HTMLDialogElement);
  const pfxMessage = element("admin-pfx-message", HTMLParagraphElement);
  const csrForm = element("admin-csr-form", HTMLFormElement);
  const mergeForm = element("admin-merge-form", HTMLFormElement);
  const deleteForm = element("admin-delete-form", HTMLFormElement);
  const csrDialog = element("admin-csr-dialog", HTMLDialogElement);
  const mergeDialog = element("admin-merge-dialog", HTMLDialogElement);
  const deleteDialog = element("admin-delete-dialog", HTMLDialogElement);
  const input = (id: string) => element(id, HTMLInputElement);
  const button = (id: string) => element(id, HTMLButtonElement);
  let authorized = false;
  let generation = 0;
  let busy = 0;
  let policy: AccessView | undefined;
  let models: AnalysisModels | undefined;
  let pfxStep: "password" | "name" | "importing" = "password";
  let pfxGeneration = 0;
  let pfxValidation: AbortController | undefined;
  let pfxUpload: { contentBase64: string; password: string } | undefined;
  let certificateNames: string[] = [];
  const certificateSelect = element("admin-requestor-certificate", HTMLSelectElement);
  const certificateSave = button("admin-requestor-certificate-save");
  const linkOf = (groupId: string) => policy?.groups.certificates?.[groupId] ?? "";
  const roles = ["requestor", "approver", "auditor"] as const;
  const groupDialog = element("admin-group-dialog", HTMLDialogElement);
  const groupForm = element("admin-group-form", HTMLFormElement);
  const groupChoices = element("admin-group-choices", HTMLDivElement);
  const groupMessage = element("admin-group-message", HTMLParagraphElement);
  let groupSelection: { role: typeof roles[number]; query: string; groups: z.infer<typeof groupSchema>[] } | undefined;
  const retentionMessage = element("admin-retention-message", HTMLParagraphElement);
  const generalMessage = element("admin-general-message", HTMLParagraphElement);
  const retentionDays = input("admin-retention-days");
  const retentionConfirmation = input("admin-retention-confirm");
  const costLink = element("admin-cost-link", HTMLAnchorElement);
  const emailSender = input("admin-email-sender");
  const emailSenderHelp = element("admin-email-sender-help", HTMLDialogElement);
  const emailProvider = element("admin-email-mode", HTMLSelectElement);
  const emailExchangeOption = element("admin-email-exchange-option", HTMLOptionElement);
  let exchangeSetup: ExchangeSetupStatus | undefined;
  const emailApprover = input("admin-email-approver");
  const emailPassword = input("admin-email-password");
  const emailTls = input("admin-email-tls");
  const emailAuth = input("admin-email-auth");
  const emailForm = element("admin-email-form", HTMLFormElement);
  const emailMessage = element("admin-email-message", HTMLParagraphElement);
  const emailTestDialog = element("admin-email-test-dialog", HTMLDialogElement);
  const emailTestMessage = element("admin-email-test-message", HTMLParagraphElement);
  const emailTestResult = element("admin-email-test-result", HTMLParagraphElement);
  let emailTestDraft: EmailDraft | undefined;
  let emailTestId: string | undefined;
  let emailTestPending = false;
  let emailTestUnconfirmed = false;
  let emailTestTimer: number | undefined;
  let emailTestDeadline = 0;
  let retention: AuditRetention | undefined;
  let generalLoaded = false;
  const tabNames = ["general", "certificates", "groups", "analysis", "operations"];
  const tabs = tabNames.map(name => ({
    tab: button(`admin-${name}-tab`), panel: element(`admin-${name}-panel`, HTMLElement),
  }));
  const selectTab = attachTabs(tabs, index => {
    if (tabNames[index] === "operations" && authorized) { void operations.load(); return; }
    if (tabNames[index] !== "general" || !authorized || generalLoaded) return;
    generalLoaded = true;
    void perform(generalMessage, loadGeneral);
    void perform(retentionMessage, loadRetention);
  });
  const selectedModel = () => models?.deployments.find(model => model.deployment === modelSelect.value)
    ?? models?.catalog?.find(model => `catalog:${model.id}` === modelSelect.value);
  const groupList = (role: typeof roles[number]) => element(`admin-${role}-list`, HTMLSelectElement);
  function selectedSigningMode(): AutomaticSigningMode {
    const mode = automaticSigningModes[automaticSigning.valueAsNumber];
    if (!mode) throw new Error(t("Ungültige Freigaberegel.", "Invalid approval rule."));
    return mode;
  }
  function renderSigning(mode = policy && !policy.warning ? resolveAutomaticSigningMode(policy.groups) : undefined) {
    if (!mode) {
      automaticSigning.value = "2";
      delete automaticSigning.dataset.mode;
      signingCurrent.value = t("Nicht bestätigt", "Unconfirmed");
      signingDescription.textContent = policy?.warning ? translateServiceMessage(policy.warning)
        : t("Einstellungen zuerst laden.", "Load the settings first.");
      automaticSigning.setAttribute("aria-valuetext", signingCurrent.value);
      return;
    }
    const option = signingOptions.find(option => option.mode === mode);
    if (!option) throw new Error(t("Ungültige Freigaberegel.", "Invalid approval rule."));
    automaticSigning.value = String(automaticSigningModes.indexOf(mode));
    automaticSigning.dataset.mode = mode;
    signingCurrent.value = option.label;
    signingDescription.textContent = option.description;
    automaticSigning.setAttribute("aria-valuetext", `${option.label}: ${option.description}`);
  }
  function controls() {
    root!.querySelectorAll<HTMLInputElement | HTMLButtonElement | HTMLSelectElement>("input,button,select")
      .forEach(node => { node.disabled = !authorized || (node.getAttribute("role") !== "tab" && busy > 0); });
    for (const role of roles) {
      const list = groupList(role);
      list.disabled = !authorized || busy > 0 || !policy?.groups[role].length;
      button(`admin-${role}-remove`).disabled = list.disabled || !list.value;
    }
    groupChoices.querySelectorAll<HTMLInputElement>("input").forEach(choice => {
      choice.disabled = !authorized || busy > 0 || !groupSelection?.groups.some(group => group.id === choice.value && group.available);
    });
    button("admin-group-select").disabled = !authorized || busy > 0 || !groupChoices.querySelector("input:checked:not(:disabled)");
    button("admin-group-cancel").disabled = !authorized;
    const group = groupList("requestor").value;
    certificateSelect.disabled = !authorized || busy > 0 || !group;
    certificateSave.disabled = certificateSelect.disabled || certificateSelect.value === linkOf(group);
    automaticSigning.disabled = !authorized || busy > 0 || !policy || !!policy.warning;
    const emailEditable = authorized && busy === 0 && !!policy && !policy.warning;
    emailProvider.disabled = emailApprover.disabled = button("admin-email-save").disabled = !emailEditable;
    const smtpMode = emailProvider.value === "smtp";
    emailSender.hidden = element("admin-email-smtp-sender-label", HTMLLabelElement).hidden = !smtpMode;
    element("admin-email-exchange-sender-row", HTMLParagraphElement).hidden = smtpMode;
    element("admin-email-exchange-sender", HTMLSpanElement).textContent = exchangeSetup?.ready
      ? exchangeSetup.sender : t("Nicht eingerichtet", "Not configured");
    emailExchangeOption.disabled = !exchangeSetup?.ready;
    const exchangeBlocked = emailProvider.value === "exchange" && !exchangeSetup?.ready;
    button("admin-email-save").disabled ||= exchangeBlocked;
    element("admin-email-exchange-status", HTMLParagraphElement).textContent = exchangeSetup?.ready
      ? t(`Exchange vorbereitet für ${exchangeSetup.sender}, vom Setup geprüft am ${exchangeSetup.verifiedAt}.`,
        `Exchange prepared for ${exchangeSetup.sender}, verified by setup at ${exchangeSetup.verifiedAt}.`)
      : exchangeSetup?.reason === "identity-changed"
        ? t("Die Signer-Identität stimmt nicht mehr mit dem Exchange-Setup überein. Setup erneut ausführen und neu laden.",
          "The signer identity no longer matches Exchange setup. Run setup again and reload.")
        : exchangeSetup?.reason === "installation-unconfirmed"
          ? t("Code-Signer-Installation nicht bestätigt. Signer zuerst installieren, dann das Exchange-Setup ausführen.",
            "Code signer installation unconfirmed. Install the signer first, then run Exchange setup.")
          : t("Exchange Online ist gesperrt: Vorbereitung der Signer-Identität nicht bestätigt. Setup-Email.ps1 ausführen und neu laden.",
            "Exchange Online is unavailable: signer identity preparation is unconfirmed. Run Setup-Email.ps1 and reload.");
    const smtp = emailEditable && smtpMode;
    element("admin-email-smtp", HTMLFieldSetElement).hidden = !smtpMode;
    root!.querySelectorAll<HTMLInputElement>("[data-admin-smtp]").forEach(node => { node.disabled = !smtp; });
    emailTls.disabled = !smtp || emailAuth.checked;
    input("admin-email-username").disabled = emailPassword.disabled = !smtp || !emailAuth.checked;
    emailSender.required = smtpMode;
    button("admin-email-test").disabled = !emailEditable || exchangeBlocked || emailProvider.value === "none" || emailTestPending;
    button("admin-email-test-status-reload").disabled = !authorized || busy > 0 || !emailTestId;
    element("admin-email-cleartext-warning", HTMLParagraphElement).hidden = emailProvider.value !== "smtp" || emailTls.checked;
    modelSelect.disabled = !authorized || busy > 0 || !policy || !models;
    const selection = selectedModel();
    modelCapacity.disabled = modelSelect.disabled || !selection?.capacityOptions;
    const existing = models?.deployments.find(model => model.deployment === modelSelect.value);
    button("admin-model-capacity-save").disabled = modelCapacity.disabled || !existing?.available
      || !modelCapacity.checkValidity() || modelCapacity.valueAsNumber === existing.capacity;
    button("admin-model-save").disabled = modelSelect.disabled
      || modelSelect.value === (policy?.groups.analysisDeployment ?? models?.defaultDeployment)
      || !(models?.deployments.some(model => model.deployment === modelSelect.value && model.available)
        || models?.catalog?.some(model => `catalog:${model.id}` === modelSelect.value && model.available));
    input("admin-pfx-name").disabled = !authorized || busy > 0 || pfxStep !== "name";
    input("admin-pfx-password").disabled = !authorized || busy > 0 || pfxStep !== "password";
    button("admin-pfx-cancel").disabled = !authorized || pfxStep === "importing";
    const editable = authorized && busy === 0 && retention !== undefined && retention.state !== "Locked";
    retentionDays.disabled = retentionConfirmation.disabled = !editable;
    retentionDays.readOnly = retention?.state === "Unlocked";
    button("admin-retention-activate").disabled = !editable || !retentionDays.checkValidity()
      || !Number.isSafeInteger(retentionDays.valueAsNumber) || retentionConfirmation.value !== "WORM";
    scanners.setEnabled(authorized && busy === 0);
    operations.setEnabled(authorized && busy === 0);
    workers.setEnabled(authorized && busy === 0);
  }
  function renderRetention() {
    element("admin-retention-status", HTMLParagraphElement).textContent = !retention ? t("Nicht bestätigt", "Unconfirmed")
      : retention.state === "Disabled" ? t("Audit-WORM ist nicht aktiviert.", "Audit WORM is not enabled.")
      : retention.state === "Locked" ? t(`Azure-WORM dauerhaft gesperrt: ${retention.days} Tage je Datensatz.`, `Azure WORM permanently locked: ${retention.days} days per record.`)
      : t(`Richtlinie mit ${retention.days} Tagen vorhanden, aber noch nicht dauerhaft gesperrt.`, `Policy exists for ${retention.days} days but is not permanently locked yet.`);
    retentionDays.value = retention && retention.state !== "Disabled" ? String(retention.days) : "";
    retentionConfirmation.value = "";
    controls();
  }
  async function loadRetention(current: () => boolean) {
    retention = undefined; renderRetention();
    const data = auditRetentionSchema.parse(await call("/api/admin/audit-retention", {}, false));
    if (!current()) return;
    retention = data; renderRetention(); retentionMessage.textContent = "";
  }
  async function loadGeneral(current: () => boolean) {
    costLink.hidden = true; costLink.removeAttribute("href");
    const data = z.object({ costAnalysisUrl: z.url().refine(value => {
      const url = new URL(value);
      return url.origin === "https://portal.azure.com" && !url.username && !url.password;
    }).nullable() }).strict().parse(await call("/api/admin/general", {}, false));
    if (!current()) return;
    if (!data.costAnalysisUrl) throw new Error(t("Kostenanalyse-Link ist nicht konfiguriert.", "Cost analysis link is not configured."));
    costLink.href = data.costAnalysisUrl; costLink.hidden = false; generalMessage.textContent = "";
  }
  retentionDays.oninput = retentionConfirmation.oninput = controls;
  emailProvider.onchange = () => {
    emailPassword.value = "";
    controls();
  };
  emailAuth.onchange = () => {
    if (emailAuth.checked) emailTls.checked = true;
    else emailPassword.value = "";
    controls();
  };
  emailTls.onchange = controls;
  function readEmailDraft(): EmailDraft {
    if (emailProvider.value === "exchange" && !exchangeSetup?.ready) {
      throw new Error(t("Exchange-Setup zuerst erfolgreich abschließen und Einstellungen neu laden.",
        "Complete Exchange setup successfully and reload settings first."));
    }
    if (!emailForm.reportValidity()) throw new Error(t("E-Mail-Feldformate prüfen.", "Check email field formats."));
    const value = emailDraftSchema.safeParse({
      mode: emailProvider.value, sender: emailProvider.value === "exchange" && exchangeSetup?.ready
        ? exchangeSetup.sender : emailSender.value.trim(),
      ...(emailApprover.value.trim() ? { approverAddress: emailApprover.value.trim() } : {}),
      ...(emailProvider.value === "smtp" ? { smtp: {
        host: input("admin-email-host").value.trim(), port: input("admin-email-port").valueAsNumber,
        tls: emailTls.checked, authentication: emailAuth.checked,
        ...(emailAuth.checked ? { username: input("admin-email-username").value.trim(),
          ...(emailPassword.value ? { password: emailPassword.value } : {}) } : {}),
      } } : {}),
    });
    if (!value.success) throw new Error(t("Gültige E-Mail-Adressen, SMTP-Server, Port (1-65535) und gegebenenfalls TLS/Benutzername angeben.",
      "Enter valid email addresses, SMTP server, port (1-65535) and TLS/username when authentication is used."));
    return value.data;
  }
  function stopEmailTestPolling() { window.clearTimeout(emailTestTimer); emailTestTimer = undefined; }
  function renderEmailTest(value: EmailTestStatus) {
    const labels: Record<EmailTestStatus["state"], string> = {
      QUEUED: t("Test wartet auf den E-Mail-Durchlauf.", "Test queued for the email phase."),
      SENDING: t("Versand gestartet, Annahme noch nicht bestätigt.", "Dispatch started, acceptance not confirmed yet."),
      ACCEPTED: t("Test vom Mailtransport angenommen; dies bestätigt nicht die Zustellung.", "Test accepted by the mail transport; this does not confirm delivery."),
      FAILED: t("Test fehlgeschlagen.", "Test failed."),
      UNCERTAIN: t("Versand unklar. Vor Wiederholung Mailserver-Trace prüfen.", "Send outcome unknown. Check mail-server trace before repeating."),
      EXPIRED: t("Test ohne Versand abgelaufen.", "Test expired without dispatch."),
    };
    emailTestResult.textContent = `${labels[value.state]} ${["FAILED", "UNCERTAIN"].includes(value.state) ? value.message : ""} (${value.id})`;
    emailTestPending = ["QUEUED", "SENDING"].includes(value.state);
    emailTestUnconfirmed = value.state === "UNCERTAIN";
    controls();
  }
  async function pollEmailTest(current: () => boolean) {
    const id = emailTestId;
    if (!id || !current()) return;
    stopEmailTestPolling();
    try {
      const state = emailTestStatusSchema.parse(await call(`/api/admin/email-notifications/test/${encodeURIComponent(id)}`, {}, false));
      if (!current() || emailTestId !== id) return;
      if (state.id !== id) throw new Error(t("Mailtest-ID stimmt nicht überein.", "Email test ID mismatch."));
      renderEmailTest(state);
      if (emailTestPending && Date.now() < emailTestDeadline) {
        emailTestTimer = window.setTimeout(() => { void pollEmailTest(current); }, 5000);
      } else if (emailTestPending) {
        emailTestResult.textContent += t(" Status später erneut prüfen; nicht blind erneut senden.", " Check the status later; do not blindly resend.");
      }
    } catch (error) {
      if (!current() || emailTestId !== id) return;
      emailTestPending = false; emailTestUnconfirmed = true; controls();
      emailTestResult.textContent = t(`Teststatus nicht bestätigt (${id}). Nicht erneut senden; Teststatus prüfen. `,
        `Test status unconfirmed (${id}). Do not resend; check test status. `)
        + (error instanceof Error ? translateServiceMessage(error.message) : t("Abruf fehlgeschlagen.", "Status request failed."));
    }
  }
  button("admin-email-test").onclick = () => {
    try {
      if (emailTestUnconfirmed && !window.confirm(t("Der vorherige Test ist nicht bestätigt. Erst den Mailserver-Trace prüfen; eine weitere Testmail könnte doppelt ankommen. Trotzdem einen neuen Test vorbereiten?",
        "The previous test is unconfirmed. Check mail-server trace first; another test email could be a duplicate. Prepare a new test anyway?"))) return;
      emailTestDraft = readEmailDraft();
      if (emailTestDraft.mode === "none") return;
      input("admin-email-test-recipient").value = "";
      emailTestMessage.textContent = "";
      emailTestDialog.showModal();
    } catch (error) { emailMessage.textContent = error instanceof Error ? error.message : t("Eingaben prüfen.", "Check the entries."); }
  };
  button("admin-email-test-cancel").onclick = () => { emailTestDialog.close(); };
  emailTestDialog.onclose = () => { emailTestDraft = undefined; input("admin-email-test-recipient").value = ""; };
  button("admin-email-test-status-reload").onclick = () => {
    const version = generation;
    void pollEmailTest(() => authorized && generation === version);
  };
  element("admin-email-test-form", HTMLFormElement).onsubmit = event => {
    event.preventDefault();
    if (!policy || !emailTestDraft) return;
    const data = emailTestRequestSchema.safeParse({
      id: crypto.randomUUID(), revision: policy.revision, recipient: input("admin-email-test-recipient").value.trim(), settings: emailTestDraft,
    });
    if (!data.success) { emailTestMessage.textContent = t("Gültige Zieladresse erforderlich.", "Valid recipient address required."); return; }
    void perform(emailTestMessage, async current => {
      emailTestId = data.data.id; emailTestPending = true; emailTestDeadline = Date.now() + 960000;
      stopEmailTestPolling(); emailPassword.value = ""; emailTestDraft = undefined;
      button("admin-email-test-status-reload").hidden = false;
      try {
        const state = emailTestStatusSchema.parse(await call("/api/admin/email-notifications/test", json("POST", data.data), false));
        if (!current()) return;
        if (state.id !== emailTestId) throw new Error(t("Mailtest-ID stimmt nicht überein.", "Email test ID mismatch."));
        emailTestDialog.close(); renderEmailTest(state); void pollEmailTest(current);
      } catch (error) {
        if (current()) {
          emailTestPending = false; emailTestUnconfirmed = true;
          emailTestDialog.close();
          emailTestResult.textContent = t(`Testauftrag nicht bestätigt (${emailTestId}). Nicht erneut senden; zuerst Teststatus prüfen.`,
            `Test request unconfirmed (${emailTestId}). Do not resend; check test status first.`)
            + (error instanceof Error ? ` ${translateServiceMessage(error.message)}` : "");
        }
        throw error;
      }
    });
  };
  button("admin-email-reload").onclick = () => { void perform(emailMessage, async current => {
    policy = undefined; renderGroups();
    await Promise.all([loadAccess(current), loadExchangeSetup(current)]);
    if (current()) emailMessage.textContent = "";
  }); };
  emailForm.onsubmit = event => {
    event.preventDefault();
    if (!policy || policy.warning) return;
    void perform(emailMessage, async current => {
      const data = emailSettingsRequestSchema.parse({ revision: policy!.revision, ...readEmailDraft() });
      try {
        const saved = accessViewSchema.parse(await call("/api/admin/email-notifications", json("PUT", data), false));
        if (!current()) return;
        policy = saved; renderGroups();
        emailMessage.textContent = t("E-Mail-Einstellungen gespeichert. Mailserver/Postfach und Berechtigungen separat einrichten; mit Testversand prüfen. Signierung bleibt unabhängig.",
          "Email settings saved. Configure mail server/mailbox and permissions separately; verify with a test email. Signing remains independent.");
      } catch (error) {
        if (current()) { policy = undefined; renderGroups(); }
        throw error;
      } finally { emailPassword.value = ""; }
    });
  };
  button("admin-retention-reload").onclick = () => { void perform(retentionMessage, loadRetention); };
  element("admin-retention-form", HTMLFormElement).onsubmit = event => {
    event.preventDefault();
    if (!retention || retention.state === "Locked") return;
    const data = auditRetentionActivationSchema.safeParse({
      days: retentionDays.valueAsNumber, etag: retention.etag, confirmed: true, confirmation: retentionConfirmation.value,
    });
    if (!data.success) { retentionMessage.textContent = t("Gültige Tageszahl und WORM-Bestätigung erforderlich.", "Valid retention days and WORM confirmation required."); return; }
    if (!window.confirm(t(`Audit-WORM für ${data.data.days} Tage ab Erstellung jedes Datensatzes aktivieren? Die Azure-Richtlinie wird dauerhaft gesperrt und kann nicht entfernt oder verkürzt werden.`,
      `Enable audit WORM for ${data.data.days} days from each record's creation? The Azure policy will be permanently locked and cannot be removed or shortened.`))) return;
    void perform(retentionMessage, async current => {
      retention = undefined; renderRetention();
      const result = auditRetentionSchema.parse(await call("/api/admin/audit-retention", json("POST", data.data), false));
      if (!current()) return;
      if (result.state !== "Locked" || result.days !== data.data.days) throw new Error(t("WORM-Sperre nicht bestätigt. Status neu laden.", "WORM lock unconfirmed. Reload the status."));
      retention = result; renderRetention();
      retentionMessage.textContent = t("Audit-WORM von Azure bestätigt. Diese Einstellung bleibt gesperrt.", "Audit WORM confirmed by Azure. This setting remains locked.");
    });
  };
  function renderCurrentModel() {
    const active = policy && !policy.warning && models ? policy.groups.analysisDeployment ?? models.defaultDeployment : undefined;
    const model = models?.deployments.find(item => item.deployment === active);
    const unknown = t("Nicht bestätigt", "Unconfirmed");
    element("admin-model-current-deployment", HTMLElement).textContent = active ?? unknown;
    element("admin-model-current-name", HTMLElement).textContent = model
      ? `${model.model} / ${model.version}${model.available ? "" : t(" (nicht bereit)", " (not ready)")}` : unknown;
    element("admin-model-current-capacity", HTMLElement).textContent = model?.capacity?.toString() ?? unknown;
  }
  function renderModelChoices() {
    renderCurrentModel();
    const selected = policy?.groups.analysisDeployment ?? models?.defaultDeployment;
    modelSelect.replaceChildren();
    const deployed = document.createElement("optgroup");
    deployed.label = t("Bereitgestellte Deployments", "Existing deployments");
    for (const model of models?.deployments ?? []) {
      const option = document.createElement("option");
      option.value = model.deployment;
      option.textContent = `${model.deployment} / ${model.model} / ${model.version}${model.available ? "" : t(" (nicht bereit)", " (not ready)")}`;
      option.disabled = !model.available;
      deployed.append(option);
    }
    modelSelect.append(deployed);
    const catalog = document.createElement("optgroup");
    catalog.label = t("Azure-Modellkatalog: Bereitstellung bei Bedarf", "Azure model catalogue: deploy on demand");
    for (const model of models?.catalog ?? []) {
      const option = document.createElement("option");
      option.value = `catalog:${model.id}`;
      option.textContent = `${model.format} / ${model.model} / ${model.version} - ${model.available
        ? t(`${model.sku}, Kapazität ${model.capacity}`, `${model.sku}, capacity ${model.capacity}`)
        : model.reason === undefined ? model.reason : translateServiceMessage(model.reason)}`;
      option.disabled = !model.available;
      catalog.append(option);
    }
    modelSelect.append(catalog);
    if (selected && !models?.deployments.some(model => model.deployment === selected)) {
      const option = document.createElement("option");
      option.value = selected; option.textContent = t(`${selected} (nicht verfügbar)`, `${selected} (unavailable)`); option.disabled = true;
      modelSelect.append(option);
    }
    modelSelect.value = selected ?? "";
    renderCapacity();
  }
  function renderCapacity() {
    const model = selectedModel();
    modelCapacity.value = model?.capacity?.toString() ?? "";
    modelCapacity.min = String(model?.capacityOptions?.minimum ?? 1);
    modelCapacity.max = model?.capacityOptions?.maximum.toString() ?? "";
    modelCapacity.step = String(model?.capacityOptions?.step ?? 1);
  }
  function renderCertificateChoices() {
    const group = groupList("requestor").value;
    const linked = group ? linkOf(group) : "";
    const standard = document.createElement("option");
    standard.value = ""; standard.textContent = t("Standard: Zertifikat mit der längsten Laufzeit", "Default: certificate with the longest validity");
    certificateSelect.replaceChildren(standard);
    for (const name of new Set([...certificateNames, ...(linked ? [linked] : [])])) {
      const option = document.createElement("option");
      option.value = name;
      option.textContent = certificateNames.includes(name) ? name : t(`${name} (nicht verwendbar)`, `${name} (unusable)`);
      certificateSelect.append(option);
    }
    certificateSelect.value = linked;
  }
  async function perform(message: HTMLElement, action: (current: () => boolean) => Promise<void>, valid = () => true) {
    if (!authorized) return;
    const version = generation;
    busy++; controls(); message.textContent = t("Vorgang läuft...", "Operation in progress...");
    const dialogMessage = root!.querySelector<HTMLElement>("dialog[open] [data-admin-message]");
    if (dialogMessage) dialogMessage.textContent = t("Vorgang läuft...", "Operation in progress...");
    const current = () => authorized && version === generation && valid();
    try { await action(current); }
    catch (error) {
      if (current()) {
        message.textContent = error instanceof Error ? translateServiceMessage(error.message) : t("Administrationsvorgang fehlgeschlagen.", "Administration operation failed.");
        if (dialogMessage) dialogMessage.textContent = message.textContent;
      }
    } finally { busy--; controls(); }
  }
  function json(method: string, body: unknown): RequestInit {
    return { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  }
  function matchingName(actual: string, expected: string) {
    if (actual !== expected) throw new Error(t("Zertifikatsantwort gehört nicht zum angeforderten Namen. Status neu laden.", "Certificate response does not match the requested name. Reload the status."));
  }
  const csrDownloadMessage = t("CSR-Download gestartet. Bei Microsoft AD CS die Code-Signing-Vorlage mit certreq -submit -attrib \"CertificateTemplate:<Vorlagenname>\" angeben.",
    "CSR download started. For Microsoft AD CS, specify the code-signing template with certreq -submit -attrib \"CertificateTemplate:<TemplateName>\".");
  async function downloadCsr(name: string, current: () => boolean) {
    const result = csrViewSchema.parse(await call(`/api/admin/certificates/${encodeURIComponent(name)}/csr`, {}, false));
    if (!current()) return;
    matchingName(result.name, name);
    const url = URL.createObjectURL(new Blob([result.csrPem], { type: "application/pkcs10" }));
    const link = document.createElement("a"); link.href = url; link.download = `${name}.csr`;
    document.body.append(link);
    try { link.click(); }
    finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
    certMessage.textContent = csrDownloadMessage;
  }
  function closeGroupDialog() {
    const role = groupSelection?.role;
    groupDialog.close(); groupSelection = undefined;
    groupForm.reset(); groupChoices.replaceChildren(); groupMessage.textContent = "";
    if (authorized && role) input(`admin-${role}-id`).focus();
  }
  function selectGroup(role: typeof roles[number], group: z.infer<typeof groupSchema>) {
    input(`admin-${role}-id`).value = group.id;
    accessMessage.textContent = t(`Gruppe ${group.displayName} (${group.id}) ausgewählt. Zum Speichern hinzufügen.`,
      `Group ${group.displayName} (${group.id}) selected. Add it to save.`);
  }
  function cancelGroupSelection() {
    closeGroupDialog();
    accessMessage.textContent = t("Gruppenauswahl abgebrochen. Es wurde keine Gruppe hinzugefügt.", "Group selection cancelled. No group was added.");
  }
  button("admin-group-cancel").onclick = cancelGroupSelection;
  groupDialog.oncancel = event => { event.preventDefault(); cancelGroupSelection(); };
  groupDialog.onkeydown = event => {
    if (event.key === "Escape") { event.preventDefault(); cancelGroupSelection(); }
  };
  groupChoices.onchange = controls;
  groupForm.onsubmit = event => {
    event.preventDefault();
    if (!authorized || busy > 0) return;
    const choice = groupChoices.querySelector<HTMLInputElement>("input:checked");
    const group = groupSelection?.groups.find(group => group.id === choice?.value && group.available);
    if (!group || !groupSelection) {
      groupMessage.textContent = t("Bitte eine Gruppe auswählen.", "Please select a group."); return;
    }
    if (input(`admin-${groupSelection.role}-id`).value.trim() !== groupSelection.query) {
      closeGroupDialog();
      accessMessage.textContent = t("Suchbegriff geändert. Bitte erneut suchen.", "Search changed. Please search again."); return;
    }
    selectGroup(groupSelection.role, group);
    closeGroupDialog();
  };
  function renderGroups() {
    for (const role of roles) {
      const list = groupList(role);
      list.replaceChildren();
      for (const id of policy?.groups[role] ?? []) {
        const group = policy?.directory.find(group => group.id === id);
        const option = document.createElement("option");
        option.value = id;
        const linked = role === "requestor" ? linkOf(id) : "";
        option.textContent = `${group?.displayName ?? id} (${id})${group && !group.available ? t(" - nicht auffindbar", " - not found") : ""}${linked ? t(` - Zertifikat: ${linked}`, ` - Certificate: ${linked}`) : ""}`;
        list.append(option);
      }
      if (!policy?.groups[role].length) {
        const option = document.createElement("option");
        option.disabled = true; option.textContent = t("Keine Gruppe: Rolle gesperrt.", "No group: role blocked.");
        list.append(option);
      }
      list.value = "";
    }
    renderCertificateChoices();
    timestampInput.value = policy?.groups.timestampUrl ?? "";
    const email = policy?.groups.emailNotifications;
    emailProvider.value = email ? emailMode(email) : "none";
    emailSender.value = email && emailMode(email) !== "exchange" ? email.sender : "";
    emailApprover.value = email?.approverAddress ?? "";
    input("admin-email-host").value = email?.smtp?.host ?? "";
    input("admin-email-port").value = String(email?.smtp?.port ?? 587);
    emailTls.checked = email?.smtp?.tls ?? true;
    emailAuth.checked = email?.smtp?.authentication ?? false;
    input("admin-email-username").value = email?.smtp?.username ?? "";
    emailPassword.value = "";
    emailPassword.placeholder = email?.smtp?.passwordVersion ? t("Gespeichert; leer lassen zum Beibehalten", "Saved; leave blank to retain") : "";
    element("admin-email-status", HTMLParagraphElement).textContent = !policy || policy.warning ? t("Nicht bestätigt", "Unconfirmed")
      : policy.groups.emailNotifications?.enabled
        ? t(`${emailMode(policy.groups.emailNotifications)} aktiv für Abschlüsse nach ${policy.groups.emailNotifications.activeFrom}.`,
          `${emailMode(policy.groups.emailNotifications)} enabled for outcomes after ${policy.groups.emailNotifications.activeFrom}.`)
        : t("E-Mail-Versand ist deaktiviert.", "Email delivery is disabled.");
    renderSigning();
    renderModelChoices();
  }
  async function saveGroups(groups: AccessGroups, current: () => boolean, success: string, target: HTMLElement = accessMessage) {
    if (!policy) throw new Error(t("Gruppen zuerst neu laden.", "Reload the groups first."));
    const result = accessViewSchema.parse(await call("/api/admin/access", json("PUT", { revision: policy.revision, groups }), false));
    if (!current()) return;
    policy = result;
    renderGroups(); target.textContent = success;
    await refreshIdentity();
  }
  async function loadAccess(current: () => boolean) {
    const data = accessViewSchema.parse(await call("/api/admin/access", {}, false));
    if (!current()) return;
    policy = data;
    renderGroups();
    accessMessage.textContent = data.warning != null ? translateServiceMessage(data.warning) : t(`Gruppen geladen. ${data.updatedAt ? `Letzte Änderung: ${data.updatedAt}` : "Initiale Setup-Gruppen."}`,
      `Groups loaded. ${data.updatedAt ? `Last change: ${data.updatedAt}` : "Initial setup groups."}`);
  }
  async function loadExchangeSetup(current: () => boolean) {
    exchangeSetup = undefined; controls();
    const data = exchangeSetupStatusSchema.parse(await call("/api/admin/email-notifications/exchange-setup", {}, false));
    if (!current()) return;
    exchangeSetup = data;
    emailMessage.textContent = "";
    controls();
  }
  async function loadModels(current: () => boolean) {
    models = undefined;
    renderCurrentModel();
    controls();
    const data = analysisModelsSchema.parse(await call("/api/admin/analysis-models", {}, false));
    if (!current()) return;
    models = data;
    renderModelChoices();
    modelMessage.textContent = t(`${data.deployments.length} Deployments und ${data.catalog?.length ?? 0} Katalogeinträge geladen. Nicht geeignete Modelle sind mit Begründung gesperrt.`,
      `${data.deployments.length} deployments and ${data.catalog?.length ?? 0} catalogue entries loaded. Unsuitable models are disabled with a reason.`);
  }
  async function loadCertificates(current: () => boolean) {
    const data = certificateListSchema.parse(await call("/api/admin/certificates", {}, false));
    if (!current()) return;
    certificateNames = data.certificates.filter(cert => cert.state === "READY").map(cert => cert.name);
    renderCertificateChoices();
    certRows.replaceChildren();
    for (const cert of data.certificates) {
      const row = document.createElement("tr");
      for (const value of [`${cert.name} / ${cert.state}${cert.protected ? "" : t(" - Schlüsselschutz nicht bestätigt", " - key protection unconfirmed")}`,
        cert.subject, cert.expiresAt ?? "-", cert.thumbprint]) {
        const cell = document.createElement("td"); cell.textContent = value; row.append(cell);
      }
      const actions = document.createElement("td");
      function action(label: string, execute: () => void) {
        const node = document.createElement("button"); node.type = "button"; node.textContent = label;
        node.onclick = execute; actions.append(node);
      }
      if (cert.state === "PENDING") {
        action(t("CSR herunterladen", "Download CSR"), () => { void perform(certMessage, async current => {
          await downloadCsr(cert.name, current);
        }); });
        action(t("Signierte Antwort importieren", "Import signed response"), () => { mergeForm.reset(); input("admin-merge-name").value = cert.name; mergeDialog.showModal(); });
      }
      action(t("Löschen", "Delete"), () => {
        deleteForm.reset(); element("admin-delete-name", HTMLElement).textContent = cert.name; deleteDialog.showModal();
      });
      row.append(actions); certRows.append(row);
    }
    certMessage.textContent = data.certificates.some(cert => ["UNSAFE", "FAILED"].includes(cert.state))
      ? t("Achtung: Nicht verwendbare Zertifikate oder fehlgeschlagene Requests vorhanden. Status und Schlüsselschutz prüfen.", "Warning: Unusable certificates or failed requests exist. Check the status and key protection.")
      : data.certificates.length ? t("Zertifikate geladen.", "Certificates loaded.") : t("Noch keine Code-Signing-Zertifikate oder Requests.", "No code-signing certificates or requests yet.");
  }
  modelSelect.onchange = () => { renderCapacity(); controls(); };
  modelCapacity.oninput = controls;
  button("admin-model-capacity-save").onclick = () => { void perform(modelMessage, async current => {
    const model = models?.deployments.find(model => model.deployment === modelSelect.value);
    const capacity = modelCapacity.valueAsNumber;
    if (!policy || !model?.capacityOptions || !model.capacity || !modelCapacity.checkValidity() || !Number.isSafeInteger(capacity)) {
      throw new Error(t("Gültige Kapazität und ein vorhandenes Deployment auswählen.", "Select a valid capacity and an existing deployment."));
    }
    if (!window.confirm(t(`Kapazität von ${model.deployment} von ${model.capacity} auf ${capacity} ändern? Azure-Kosten und Durchsatz ändern sich; laufende Anfragen können kurzzeitig betroffen sein.`,
      `Change ${model.deployment} capacity from ${model.capacity} to ${capacity}? Azure costs and throughput will change; running requests may be temporarily affected.`))) return;
    const result = z.object({ deployment: analysisDeploymentSchema, capacity: z.number().int().positive() }).strict().parse(
      await call(`/api/admin/analysis-models/${encodeURIComponent(model.deployment)}/capacity`,
        json("PUT", { capacity, expectedCapacity: model.capacity, revision: policy.revision, confirmed: true }), false));
    if (!current()) return;
    if (result.deployment !== model.deployment || result.capacity !== capacity) throw new Error(t("Kapazität nicht bestätigt.", "Capacity not confirmed."));
    await loadModels(current);
    if (current()) modelMessage.textContent = t(`Kapazität ${capacity} gespeichert und von Azure bestätigt.`, `Capacity ${capacity} saved and confirmed by Azure.`);
  }); };
  button("admin-model-reload").onclick = () => { void perform(modelMessage, async current => {
    await loadAccess(current);
    if (current()) await loadModels(current);
  }); };
  button("admin-model-save").onclick = () => { void perform(modelMessage, async current => {
    if (!policy || !models) throw new Error(t("Einstellungen und Modelldeployments zuerst neu laden.", "Reload settings and model deployments first."));
    const catalogModel = models.catalog?.find(model => `catalog:${model.id}` === modelSelect.value && model.available);
    let deployment: string;
    if (catalogModel) {
      const capacity = modelCapacity.valueAsNumber;
      if (!modelCapacity.checkValidity() || !Number.isSafeInteger(capacity)) throw new Error(t("Gültige Modellkapazität eingeben.", "Enter a valid model capacity."));
      if (!window.confirm(t(`${catalogModel.model} / ${catalogModel.version} mit ${catalogModel.sku}, Kapazität ${capacity}, bereitstellen? Azure-Verbrauchskosten entstehen. ${
        catalogModel.sku === "GlobalStandard" ? "GlobalStandard kann Daten außerhalb der EU verarbeiten. " : ""
      }Die Auswahl wird erst nach erfolgreichem Structured-Outputs-Test gespeichert.`,
      `Deploy ${catalogModel.model} / ${catalogModel.version} with ${catalogModel.sku}, capacity ${capacity}? Azure usage charges apply. ${
        catalogModel.sku === "GlobalStandard" ? "GlobalStandard may process data outside the EU. " : ""
      }The selection will only be saved after a successful Structured Outputs test.`))) return;
      const result = analysisModelDeploymentResultSchema.parse(await call("/api/admin/analysis-models/deploy",
        json("POST", { model: catalogModel.id, sku: catalogModel.sku, capacity,
          revision: policy.revision, confirmed: true }), false));
      if (!current()) return;
      deployment = result.deployment;
      await loadModels(current);
      if (!current()) return;
    } else {
      deployment = analysisDeploymentSchema.parse(modelSelect.value);
      if (!models.deployments.some(model => model.deployment === deployment && model.available)) {
        throw new Error(t("Ein verfügbares Modell oder Deployment auswählen.", "Select an available model or deployment."));
      }
    }
    await saveGroups({ ...policy.groups, analysisDeployment: deployment }, current,
      t(`Analysemodell ${deployment} getestet und gespeichert. Gilt ab dem nächsten Check-in.`, `Analysis model ${deployment} tested and saved. Applies from the next check-in.`), modelMessage);
  }); };
  for (const role of roles) {
    const label = role === "requestor" ? "Code-Signing-Requestor" : role === "approver" ? "Approver" : "Auditor";
    groupList(role).onchange = () => { if (role === "requestor") renderCertificateChoices(); controls(); };
    input(`admin-${role}-id`).oninput = () => { if (groupSelection?.role === role) closeGroupDialog(); };
    button(`admin-${role}-search`).onclick = () => {
      const query = input(`admin-${role}-id`).value.trim();
      void perform(accessMessage, async current => {
        if (query.length < 2) throw new Error(t("Mindestens zwei Zeichen für die Gruppensuche eingeben.", "Enter at least two characters to find a group."));
        const result = groupSearchSchema.parse(await call(`/api/admin/groups?query=${encodeURIComponent(query)}`, {}, false));
        if (!current()) return;
        if (!result.groups.length) {
          accessMessage.textContent = t("Keine passende Entra-Sicherheitsgruppe gefunden.", "No matching Entra security group found."); return;
        }
        const onlyGroup = result.groups.length === 1 && !result.more ? result.groups[0] : undefined;
        if (onlyGroup) {
          if (!onlyGroup.available) throw new Error(t("Entra-Gruppe nicht auffindbar.", "Entra group not found."));
          selectGroup(role, onlyGroup); return;
        }
        groupSelection = { role, query, groups: result.groups };
        groupChoices.replaceChildren();
        for (const group of result.groups) {
          const label = document.createElement("label"); label.className = "admin-checkbox";
          const choice = document.createElement("input"); choice.type = "radio"; choice.name = "group"; choice.value = group.id;
          choice.required = true; choice.disabled = !group.available;
          const text = document.createElement("span"); text.textContent = `${group.displayName} (${group.id})`;
          label.append(choice, text); groupChoices.append(label);
        }
        groupMessage.textContent = t(`${result.groups.length} Treffer für "${query}". Eine Gruppe anhand ihrer Objekt-ID auswählen.`,
          `${result.groups.length} matches for "${query}". Select a group by its object ID.`)
          + (result.more ? t(" Weitere Treffer vorhanden. Für eine genauere Suche abbrechen und den Suchbegriff eingrenzen.",
            " More results exist. To refine the search, cancel and enter a more specific name.") : "");
        accessMessage.textContent = t("Gruppe im Dialog auswählen.", "Select a group in the dialog.");
        groupDialog.showModal();
      }, () => input(`admin-${role}-id`).value.trim() === query);
    };
    button(`admin-${role}-add`).onclick = () => { void perform(accessMessage, async current => {
      const selected = z.uuid().safeParse(input(`admin-${role}-id`).value.trim());
      if (!selected.success) throw new Error(t("Zuerst eine Gruppe suchen und auswählen oder eine gültige Objekt-ID eingeben.", "First find and select a group, or enter a valid object ID."));
      const id = selected.data.toLowerCase();
      if (!policy) throw new Error(t("Gruppen zuerst neu laden.", "Reload the groups first."));
      if (policy.groups[role].includes(id) || policy.groups[role].length >= 10) throw new Error(t("Gruppe bereits vorhanden oder zehn Gruppen erreicht.", "Group already exists or the limit of ten groups has been reached."));
      const group = groupSchema.parse(await call(`/api/admin/groups/${encodeURIComponent(id)}`, {}, false));
      if (!current()) return;
      if (!group.available) throw new Error(t("Entra-Gruppe nicht auffindbar.", "Entra group not found."));
      await saveGroups({ ...policy.groups, [role]: [...policy.groups[role], id] }, current,
        t(`${label}-Gruppe ${group.displayName} hinzugefügt und gespeichert.`, `${label} group ${group.displayName} added and saved.`));
      if (current()) input(`admin-${role}-id`).value = "";
    }); };
    button(`admin-${role}-remove`).onclick = () => {
      const id = groupList(role).value;
      if (!policy || !policy.groups[role].includes(id)) return;
      const name = policy.directory.find(group => group.id === id)?.displayName ?? id;
      if (policy.groups[role].length === 1
        && !window.confirm(t(`${name} ist die letzte ${label}-Gruppe. Nach dem Entfernen ist die Rolle ${label} gesperrt. Fortfahren?`, `${name} is the last ${label} group. Removing it will block the ${label} role. Continue?`))) return;
      void perform(accessMessage, async current => {
        if (!policy) throw new Error(t("Gruppen zuerst neu laden.", "Reload the groups first."));
        const certificates = Object.fromEntries(Object.entries(policy.groups.certificates ?? {})
          .filter(([group]) => role !== "requestor" || group !== id));
        await saveGroups({ ...policy.groups, [role]: policy.groups[role].filter(value => value !== id), certificates }, current,
          t(`${label}-Gruppe ${name} entfernt und gespeichert.`, `${label} group ${name} removed and saved.`));
      });
    };
  }
  certificateSelect.onchange = controls;
  automaticSigning.oninput = () => {
    if (!authorized || busy > 0 || !policy || policy.warning) { renderSigning(); return; }
    renderSigning(selectedSigningMode());
  };
  automaticSigning.onchange = () => {
    if (!authorized || busy > 0 || !policy || policy.warning) { renderSigning(); return; }
    const mode = selectedSigningMode();
    const restoreFocus = document.activeElement === automaticSigning;
    const focusGeneration = generation;
    void perform(signingMessage, async current => {
      if (!policy) throw new Error(t("Einstellungen zuerst neu laden.", "Reload the settings first."));
      try {
        await saveGroups({ ...policy.groups, automaticSigningMode: mode, automaticSigningEnabled: mode !== "manual" }, current,
          t("Freigaberegel gespeichert.", "Approval rule saved."), signingMessage);
      } finally {
        if (current()) renderSigning();
      }
    }).finally(() => {
      if (restoreFocus && authorized && generation === focusGeneration && !automaticSigning.disabled
        && automaticSigning.offsetParent !== null && document.activeElement === document.body) automaticSigning.focus();
    });
  };
  button("admin-timestamp-save").onclick = () => {
    void perform(timestampMessage, async current => {
      if (!policy) throw new Error(t("Einstellungen zuerst neu laden.", "Reload the settings first."));
      const value = timestampInput.value.trim();
      if (value && !timestampUrlSchema.safeParse(value).success) throw new Error(t("Gültige http(s)-URL ohne Benutzername, Passwort oder Fragment eingeben.", "Enter a valid http(s) URL without a username, password or fragment."));
      if (value === (policy.groups.timestampUrl ?? "")) { timestampMessage.textContent = t("Keine Änderung.", "No change."); return; }
      const groups: AccessGroups = { ...policy.groups };
      if (value) groups.timestampUrl = value; else delete groups.timestampUrl;
      if (value) timestampMessage.textContent = t("Testanfrage an den Zeitstempelserver läuft...", "Test request to the timestamp server in progress...");
      await saveGroups(groups, current, value
        ? t(`Zeitstempelserver ${value} geprüft und gespeichert. Gilt ab dem nächsten Check-in.`, `Timestamp server ${value} checked and saved. Applies from the next check-in.`)
        : t("Zeitstempel deaktiviert. Neue Check-ins werden ohne Zeitstempel signiert.", "Timestamping disabled. New check-ins will be signed without a timestamp."), timestampMessage);
    });
  };
  certificateSave.onclick = () => {
    const group = groupList("requestor").value;
    if (!policy || !policy.groups.requestor.includes(group)) return;
    const name = certificateSelect.value;
    const groupName = policy.directory.find(entry => entry.id === group)?.displayName ?? group;
    void perform(accessMessage, async current => {
      if (!policy) throw new Error(t("Gruppen zuerst neu laden.", "Reload the groups first."));
      const certificates = { ...policy.groups.certificates };
      if (name) certificates[group] = name; else delete certificates[group];
      await saveGroups({ ...policy.groups, certificates }, current, name
        ? t(`Gruppe ${groupName} signiert ab dem nächsten Check-in mit Zertifikat ${name}.`, `Group ${groupName} will sign with certificate ${name} from the next check-in.`)
        : t(`Gruppe ${groupName} verwendet wieder das Zertifikat mit der längsten Laufzeit.`, `Group ${groupName} will again use the certificate with the longest validity.`));
      if (current()) { groupList("requestor").value = group; renderCertificateChoices(); }
    });
  };
  button("admin-access-reload").onclick = () => { void perform(accessMessage, loadAccess); };
  button("admin-cert-reload").onclick = () => { void perform(certMessage, loadCertificates); };
  button("admin-email-sender-info").onclick = () => emailSenderHelp.showModal();
  button("admin-csr-open").onclick = () => csrDialog.showModal();
  root.querySelectorAll<HTMLButtonElement>("[data-admin-close]").forEach(node => { node.onclick = () => node.closest("dialog")?.close(); });
  async function fileBase64(id: string) {
    const file = input(id).files?.[0];
    if (!file || file.size < 1 || file.size > 512000) throw new Error(t("Datei mit 1 bis 512000 Bytes auswählen.", "Select a file of 1 to 512000 bytes."));
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 16384) binary += String.fromCharCode(...bytes.subarray(offset, offset + 16384));
    const value = btoa(binary); bytes.fill(0); return value;
  }
  function renderPfxStep() {
    element("admin-pfx-password-step", HTMLElement).hidden = pfxStep !== "password";
    element("admin-pfx-name-step", HTMLElement).hidden = pfxStep === "password";
    input("admin-pfx-name").required = pfxStep === "name";
    button("admin-pfx-continue").textContent = pfxStep === "password" ? t("Kennwort prüfen", "Verify password")
      : pfxStep === "name" ? t("Zertifikat importieren", "Import certificate") : t("Import läuft...", "Import in progress...");
  }
  function closePfx() {
    pfxGeneration++;
    pfxValidation?.abort(); pfxValidation = undefined;
    pfxUpload = undefined; pfxStep = "password";
    pfxForm.reset(); input("admin-pfx-file").value = "";
    pfxMessage.textContent = ""; element("admin-pfx-selected-file", HTMLElement).textContent = "";
    pfxDialog.close(); renderPfxStep(); controls();
  }
  function cancelPfx() {
    closePfx();
    certMessage.textContent = t("PFX-Import abgebrochen. Es wurde kein Zertifikat importiert.", "PFX import cancelled. No certificate was imported.");
  }
  button("admin-pfx-cancel").onclick = cancelPfx;
  pfxDialog.oncancel = event => { event.preventDefault(); if (pfxStep !== "importing") cancelPfx(); };
  input("admin-pfx-file").onchange = () => {
    const file = input("admin-pfx-file").files?.[0];
    if (!file) return;
    if (file.size < 1 || file.size > 512000) {
      certMessage.textContent = t("Datei mit 1 bis 512000 Bytes auswählen.", "Select a file of 1 to 512000 bytes.");
      input("admin-pfx-file").value = ""; return;
    }
    pfxGeneration++; pfxStep = "password"; pfxUpload = undefined; pfxForm.reset(); pfxMessage.textContent = "";
    element("admin-pfx-selected-file", HTMLElement).textContent = file.name;
    renderPfxStep(); controls(); pfxDialog.showModal(); input("admin-pfx-password").focus();
  };
  pfxForm.onsubmit = event => {
    event.preventDefault();
    const flow = pfxGeneration;
    let importFinished = false;
    void perform(certMessage, async current => {
      if (pfxStep === "password") {
        const contentBase64 = await fileBase64("admin-pfx-file");
        if (!current()) return;
        const password = input("admin-pfx-password").value;
        pfxValidation = new AbortController();
        z.object({ valid: z.literal(true) }).strict().parse(await call("/api/admin/certificates/pfx/validate",
          { ...json("POST", { contentBase64, password }), signal: pfxValidation.signal }, false));
        if (!current()) return;
        pfxValidation = undefined; pfxUpload = { contentBase64, password };
        input("admin-pfx-password").value = ""; pfxStep = "name";
        pfxMessage.textContent = ""; certMessage.textContent = t("Kennwort geprüft. Zertifikatsnamen im Dialog eingeben.", "Password verified. Enter the certificate name in the dialog.");
        renderPfxStep();
        return;
      }
      if (pfxStep !== "name" || !pfxUpload) throw new Error(t("PFX zuerst erneut auswählen und prüfen.", "Select and verify the PFX again first."));
      const name = certificateNameSchema.parse(input("admin-pfx-name").value.trim());
      const upload = pfxUpload;
      pfxStep = "importing"; renderPfxStep(); controls();
      try {
        const result = certificateViewSchema.parse(await call(`/api/admin/certificates/${encodeURIComponent(name)}/pfx`,
          json("POST", upload), false));
        matchingName(result.name, name);
        if (!current()) return;
        importFinished = true;
        closePfx();
        await loadCertificates(current);
      } catch (error) {
        if (current()) { importFinished = true; closePfx(); }
        throw error;
      }
    }, () => flow === pfxGeneration || importFinished).then(() => {
      if (pfxDialog.open && pfxStep === "name") input("admin-pfx-name").focus();
    });
  };
  csrForm.onsubmit = event => {
    event.preventDefault();
    void perform(certMessage, async current => {
      const data = certificateRequestSchema.parse({
        name: input("admin-csr-name").value.trim(), commonName: input("admin-csr-cn").value.trim(),
        organization: input("admin-csr-o").value.trim(), country: input("admin-csr-c").value,
        ...(input("admin-csr-ou").value.trim() ? { organizationalUnit: input("admin-csr-ou").value.trim() } : {}),
        ...(input("admin-csr-l").value.trim() ? { locality: input("admin-csr-l").value.trim() } : {}),
        ...(input("admin-csr-st").value.trim() ? { state: input("admin-csr-st").value.trim() } : {}),
        keySize: Number(element("admin-csr-key", HTMLSelectElement).value), validityMonths: Number(input("admin-csr-months").value),
      });
      const result = certificateRequestAcceptedSchema.parse(await call("/api/admin/certificates", json("POST", data), false));
      matchingName(result.name, data.name);
      if (!current()) return;
      csrDialog.close();
      await downloadCsr(data.name, current);
      if (!current()) return;
      await loadCertificates(current);
      if (current()) certMessage.textContent = csrDownloadMessage;
    });
  };
  mergeForm.onsubmit = event => {
    event.preventDefault();
    void perform(certMessage, async current => {
      try {
        const name = certificateReferenceSchema.parse(input("admin-merge-name").value);
        const contentBase64 = await fileBase64("admin-merge-file");
        if (!current()) return;
        const result = certificateViewSchema.parse(await call(`/api/admin/certificates/${encodeURIComponent(name)}/merge`, json("POST", { contentBase64 }), false));
        matchingName(result.name, name);
        if (current()) { mergeDialog.close(); await loadCertificates(current); }
      } finally { input("admin-merge-file").value = ""; }
    });
  };
  deleteForm.onsubmit = event => {
    event.preventDefault();
    void perform(certMessage, async current => {
      const name = element("admin-delete-name", HTMLElement).textContent;
      if (input("admin-delete-confirm").value !== name) throw new Error(t("Zertifikatsnamen exakt wiederholen.", "Repeat the certificate name exactly."));
      const result = certificateDeletedSchema.parse(await call(`/api/admin/certificates/${encodeURIComponent(name ?? "")}`,
        json("DELETE", { confirmName: name }), false));
      matchingName(result.name, name ?? "");
      if (current()) { deleteDialog.close(); await loadCertificates(current); }
    });
  };
  return {
    setAuthorized(value: boolean) {
      if (authorized === value) return;
      authorized = value; generation++; root.hidden = !value;
      scanners.setAuthorized(value);
      operations.setAuthorized(value);
      workers.setAuthorized(value);
      if (!value) {
        generalLoaded = false; retention = undefined; renderRetention(); selectTab(0);
        costLink.hidden = true; costLink.removeAttribute("href"); generalMessage.textContent = ""; retentionMessage.textContent = "";
        policy = undefined; models = undefined; exchangeSetup = undefined; modelSelect.replaceChildren(); certRows.replaceChildren();
        stopEmailTestPolling(); emailTestDialog.close(); emailTestDraft = undefined; emailTestId = undefined; emailTestPending = emailTestUnconfirmed = false;
        input("admin-email-test-recipient").value = "";
        emailTestResult.textContent = ""; emailTestMessage.textContent = ""; button("admin-email-test-status-reload").hidden = true;
        emailSender.value = emailApprover.value = emailPassword.value = ""; emailProvider.value = "none"; emailMessage.textContent = "";
        input("admin-email-host").value = input("admin-email-username").value = ""; emailPassword.placeholder = "";
        emailAuth.checked = false; emailTls.checked = true; input("admin-email-port").value = "587";
        element("admin-email-status", HTMLParagraphElement).textContent = t("Nicht bestätigt", "Unconfirmed");
        renderCurrentModel(); renderSigning(); closeGroupDialog(); closePfx();
        for (const form of [pfxForm, csrForm, mergeForm, deleteForm]) form.reset();
        for (const dialog of [csrDialog, mergeDialog, deleteDialog, emailSenderHelp]) dialog.close();
        element("admin-delete-name", HTMLElement).textContent = "";
        root.querySelectorAll<HTMLElement>("[data-admin-message]").forEach(node => { node.textContent = ""; });
        for (const role of roles) {
          groupList(role).replaceChildren(); input(`admin-${role}-id`).value = "";
        }
        accessMessage.textContent = ""; certMessage.textContent = "";
      } else {
        selectTab(0);
        void perform(accessMessage, loadAccess); void perform(certMessage, loadCertificates); void perform(modelMessage, loadModels);
        void perform(emailMessage, loadExchangeSetup);
      }
      controls();
    },
  };
}
