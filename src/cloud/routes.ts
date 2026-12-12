import { Router, raw, json, type ErrorRequestHandler, type Request } from "express";
import { z } from "zod";
import { logOperational } from "../operations.js";
import type { Authenticator, CloudActor } from "./auth.js";
import { AuthenticationError, AuthenticationUnavailableError, AuthorizationError, readAppServiceProfile, pageForRoles, pagesForRoles, type CloudPage } from "./auth.js";
import { renderLayout } from "../layout.js";
import { rolePages } from "../navigation.js";
import type { GroupAuthorizer } from "./membership.js";
import { CloudService, PilotForbiddenError, PilotInputError, PilotSubmissionError, PilotNotFoundError, checkInDetailsSchema } from "./service.js";
import type { CloudConfig } from "./config.js";
import { MAX_FILE_BYTES } from "../models.js";
import { MAX_DESCRIPTION_LENGTH, MAX_DEPARTMENT_LENGTH, checkInStages } from "../check-in.js";
import { createAdministrationRouter, AdminAuditCompletionError, type AdministrationService } from "./admin-routes.js";
import { AdminConflictError } from "./access-policy.js";
import { renderAdministrationPage } from "./admin-page.js";
import { createTranslator, type Language } from "../i18n.js";
import { AdministrationUnavailableError } from "./admin-errors.js";
import { ReleaseService, ReleaseConflictError, ReleaseUnavailableError, decisionRequestSchema } from "./releases.js";
import type { WorkerAdministration } from "./worker-administration.js";

const checkInRequestSchema = checkInDetailsSchema.extend({
  filename: z.string().min(1).max(204),
  contentBase64: z.string().min(4).max(Math.ceil(MAX_FILE_BYTES / 3) * 4).regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/),
});

export interface CloudRuntime {
  config: CloudConfig;
  service: CloudService;
  authenticator: Authenticator;
  groups: GroupAuthorizer;
  platformAuthentication: boolean;
  administration?: AdministrationService;
  releases?: ReleaseService;
  signingWorkflow?: { isEnabled(): Promise<boolean> };
  workerAdministration?: Pick<WorkerAdministration, "admit">;
}

export function createCloudRouter(runtime: CloudRuntime) {
  const router = Router();
  async function activeReleases() {
    return !runtime.signingWorkflow || await runtime.signingWorkflow.isEnabled() ? runtime.releases : undefined;
  }
  const actors = new WeakMap<Request, CloudActor>();
  const uploads = new WeakMap<Request, { processing: boolean; release: () => void }>();
  let activeUploads = 0;
  const isCheckIn = (request: Request) => request.path.toLowerCase().replace(/\/+$/, "") === "/check-ins";
  router.use(async (request, response, next) => {
    try {
      let actor: CloudActor;
      // An explicit bearer header always selects token verification. A rejected token
      // must not inherit the browser session's permissions through a fallback.
      if (runtime.platformAuthentication && request.headers.authorization === undefined) {
        const profile = readAppServiceProfile(request.get("x-ms-client-principal"), runtime.config.tenantId);
        const roles = await runtime.groups.getRoles(profile.objectId);
        pagesForRoles(roles);
        if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
          const origin = request.get("origin");
          let sameOrigin = false;
          if (origin) {
            try {
              const url = new URL(origin);
              sameOrigin = ["https:", "http:"].includes(url.protocol)
                && url.origin === origin && url.host === request.get("host");
            } catch {
              throw new AuthorizationError("Ungueltiger Anfrageursprung.");
            }
          }
          if (!sameOrigin || request.get("sec-fetch-site") !== "same-origin") {
            throw new AuthorizationError("Sitzungsbasierte Schreibzugriffe erfordern eine Same-Origin-Browseranfrage.");
          }
        }
        actor = { ...profile, roles };
      } else {
        actor = await runtime.authenticator.authenticate(request.headers.authorization);
      }
      actors.set(request, actor);
      next();
    } catch (error) {
      next(error);
    }
  });
  function actorFor(request: Request): CloudActor {
    const actor = actors.get(request);
    if (!actor) throw new AuthenticationError("Anmeldung erforderlich.");
    return actor;
  }
  async function mutate<T>(action: () => Promise<T>): Promise<T> {
    const release = await runtime.workerAdministration?.admit();
    try { return await action(); }
    finally { await release?.(); }
  }
  function submissionId(value: unknown): string {
    const result = z.uuid().safeParse(value);
    if (!result.success) throw new PilotInputError("Ungueltige Einreichungs-GUID.");
    return result.data;
  }
  router.get("/me", (request, response) => {
    const actor = actorFor(request);
    response.json({ ...actor, page: pageForRoles(actor.roles), pages: pagesForRoles(actor.roles) });
  });
  router.use("/admin", createAdministrationRouter(runtime.administration, actorFor));
  router.get("/check-ins", async (request, response, next) => {
    try {
      const query = z.object({ continuationToken: z.string().min(1).max(8192).optional() }).strict().safeParse(request.query);
      if (!query.success) throw new PilotInputError("Ungueltige Listenabfrage.");
      response.json(await runtime.service.listOwnCheckIns(actorFor(request), query.data.continuationToken));
    } catch (error) {
      next(error);
    }
  });
  router.post(["/submissions", "/check-ins"], (request, response, next) => {
    if (!actorFor(request).roles.includes("Submitter")) {
      response.status(403).json({ error: "role_required", message: "Rolle Submitter erforderlich." });
      return;
    }
    const checkIn = isCheckIn(request);
    const contentType = request.headers["content-type"]?.split(";")[0]?.trim();
    if (contentType !== (checkIn ? "application/json" : "application/octet-stream") || request.headers["content-encoding"]) {
      response.status(415).json({ error: "unsupported_body", message: checkIn ? "Unkomprimiertes application/json erforderlich." : "Unkomprimierte application/octet-stream-Dateibytes erforderlich." });
      return;
    }
    if (!checkIn && typeof request.headers["x-file-name"] !== "string") {
      response.status(400).json({ error: "invalid_filename", message: "X-File-Name erforderlich." });
      return;
    }
    if (activeUploads >= 4) {
      response.set("Retry-After", "5").status(429).json({ error: "busy", message: "Uploadkapazitaet ausgelastet. Datei wurde nicht angenommen." });
      return;
    }
    activeUploads++;
    let released = false;
    const release = () => { if (!released) { released = true; activeUploads--; } };
    const upload = { processing: false, release };
    uploads.set(request, upload);
    // Disconnecting after processing starts does not cancel durable writes.
    // Keep that admission slot until the service finishes, not merely until the socket closes.
    response.once("close", () => { if (!upload.processing) release(); });
    response.once("finish", release);
    next();
  }, (request, response, next) => {
    const parser = isCheckIn(request)
      ? json({ limit: 2 * MAX_FILE_BYTES, inflate: false })
      : raw({ type: "application/octet-stream", limit: MAX_FILE_BYTES, inflate: false });
    parser(request, response, next);
  }, async (request, response, next) => {
    const upload = uploads.get(request);
    if (upload) upload.processing = true;
    try {
      if (isCheckIn(request)) {
        const input = checkInRequestSchema.safeParse(request.body);
        if (!input.success) throw new PilotInputError("Ungueltiger Check-in: Dateiname, Base64-Datei, Beschreibung und Abteilung erforderlich; Feldlaengen beachten.");
        const { filename, contentBase64, description, department } = input.data;
        const bytes = Buffer.from(contentBase64, "base64");
        if (bytes.toString("base64") !== contentBase64) throw new PilotInputError("Ungueltige Base64-Datei.");
        response.status(201).json(await mutate(() => runtime.service.checkIn(filename, bytes, actorFor(request), { description, department })));
        return;
      }
      if (!Buffer.isBuffer(request.body)) throw new PilotInputError("Dateibytes fehlen.");
      response.status(201).json(await mutate(() => runtime.service.submit(
        String(request.headers["x-file-name"]), request.body, actorFor(request),
      )));
    } catch (error) {
      next(error);
    } finally {
      upload?.release();
    }
  });
  router.get("/submissions/:id", async (request, response, next) => {
    try {
      const id = submissionId(request.params.id);
      const actor = actorFor(request);
      if (!actor.roles.some(role => ["Submitter", "Approver", "Audit.Reader"].includes(role))) throw new PilotForbiddenError("Rolle erforderlich.");
      response.json(await ((await activeReleases()) ?? runtime.service).getSubmission(id, actor));
    } catch (error) {
      next(error);
    }
  });
  router.get("/approvals", async (request, response, next) => {
    try {
      if (!actorFor(request).roles.includes("Approver")) throw new PilotForbiddenError("Rolle Approver erforderlich.");
      const releases = await activeReleases();
      if (!releases) throw new ReleaseUnavailableError("Signaturworkflow ist noch nicht aktiviert. Gueltiges Code-Signing-Zertifikat importieren.");
      const query = z.object({ continuationToken: z.string().min(1).max(8192).optional() }).strict().safeParse(request.query);
      if (!query.success) throw new PilotInputError("Ungueltige Listenabfrage.");
      response.json(await releases.list(actorFor(request), query.data.continuationToken, "pending"));
    } catch (error) { next(error); }
  });
  router.get("/audit/submissions", async (request, response, next) => {
    try {
      if (!actorFor(request).roles.includes("Audit.Reader")) throw new PilotForbiddenError("Rolle Audit.Reader erforderlich.");
      const releases = await activeReleases();
      if (!releases) throw new ReleaseUnavailableError("Signaturworkflow ist noch nicht aktiviert.");
      const query = z.object({ continuationToken: z.string().min(1).max(8192).optional(), q: z.string().trim().min(1).max(204).optional() })
        .strict().safeParse(request.query);
      if (!query.success) throw new PilotInputError("Ungueltige Listenabfrage.");
      response.json(await releases.list(actorFor(request), query.data.continuationToken, "all", query.data.q));
    } catch (error) { next(error); }
  });
  router.get("/approvals/:id/audit", async (request, response, next) => {
    try {
      const actor = actorFor(request);
      if (!actor.roles.some(role => role === "Approver" || role === "Audit.Reader")) throw new PilotForbiddenError("Rolle Approver oder Audit.Reader erforderlich.");
      const id = submissionId(request.params.id);
      await runtime.service.getSubmission(id, actor);
      response.json({ events: await runtime.service.listAudit(id) });
    } catch (error) { next(error); }
  });
  router.post("/approvals/:id", json({ limit: 8192, inflate: false }), async (request, response, next) => {
    try {
      if (!actorFor(request).roles.includes("Approver")) throw new PilotForbiddenError("Rolle Approver erforderlich.");
      const releases = await activeReleases();
      if (!releases) throw new ReleaseUnavailableError("Signaturworkflow ist noch nicht aktiviert.");
      const input = decisionRequestSchema.safeParse(request.body);
      if (!input.success) throw new PilotInputError("Approval/Deny erfordert gepruefte Hashes und eine Begruendung (1-2000 Zeichen).");
      response.json(await mutate(() => releases.decide(submissionId(request.params.id), actorFor(request), input.data)));
    } catch (error) { next(error); }
  });
  router.get("/submissions/:id/signed", async (request, response, next) => {
    try {
      const releases = await activeReleases();
      if (!releases) throw new ReleaseUnavailableError("Signaturworkflow ist noch nicht aktiviert.");
      const download = await releases.download(submissionId(request.params.id), actorFor(request));
      response.attachment(download.filename).type("application/octet-stream").send(download.bytes);
    } catch (error) { next(error); }
  });
  router.get("/submissions/:id/original", async (request, response, next) => {
    try {
      const releases = await activeReleases();
      if (!releases) throw new ReleaseUnavailableError("Signaturworkflow ist noch nicht aktiviert.");
      const download = await releases.download(submissionId(request.params.id), actorFor(request), "original");
      response.attachment(download.filename).type("application/octet-stream").send(download.bytes);
    } catch (error) { next(error); }
  });
  router.get("/audit", async (request, response, next) => {
    try {
      if (!actorFor(request).roles.includes("Audit.Reader")) throw new PilotForbiddenError("Rolle Audit.Reader erforderlich.");
      const id = submissionId(request.query.submissionId);
      response.json({ submissionId: id, persistent: true, immutable: false, events: await runtime.service.listAudit(id) });
    } catch (error) {
      next(error);
    }
  });
  const handleError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (error instanceof AuthenticationError) {
      response.set("WWW-Authenticate", "Bearer").status(401).json({ error: "authentication_required", message: error.message });
    } else if (error instanceof PilotForbiddenError || error instanceof AuthorizationError) {
      response.status(403).json({ error: "forbidden", message: error.message });
    } else if (error instanceof AdminConflictError || error instanceof ReleaseConflictError) {
      response.status(409).json({ error: "conflict", message: error.message });
    } else if (error instanceof ReleaseUnavailableError) {
      response.status(503).json({ error: "signing_unavailable", message: error.message });
    } else if (error instanceof AdminAuditCompletionError) {
      logOperational("web.auditFailed", {}, error);
      response.status(503).json({ error: "audit_completion_failed", message: error.message });
    } else if (error instanceof AdministrationUnavailableError) {
      logOperational("web.requestFailed", {}, error);
      response.status(503).json({ error: "administration_unavailable", message: error.message });
    } else if (error instanceof PilotNotFoundError) {
      response.status(404).json({ error: "not_found", message: error.message });
    } else if (error instanceof PilotInputError) {
      response.status(400).json({ error: "invalid_input", message: error.message });
    } else if (error instanceof Error && "type" in error && error.type === "entity.too.large") {
      response.status(413).json({ error: "file_too_large", message: `Maximal ${MAX_FILE_BYTES} Bytes.` });
    } else if (error instanceof Error && "type" in error && error.type === "entity.parse.failed") {
      response.status(400).json({ error: "invalid_input", message: "Ungueltiger JSON-Anfragekoerper." });
    } else {
      logOperational("web.requestFailed", {}, error);
      response.status(503).json({
        error: error instanceof AuthenticationUnavailableError ? "authentication_unavailable" : "cloud_operation_failed",
        message: error instanceof PilotSubmissionError ? error.message : "Cloud-Vorgang nicht verfuegbar; kein bestaetigter Erfolg.",
        ...(error instanceof PilotSubmissionError ? { submissionId: error.submissionId } : {}),
      });
    }
  };
  router.use(handleError);
  return router;
}

function submissionConsole(mode: "approval" | "audit", language: Language): string {
  const t = createTranslator(language);
  const decision = mode === "approval";
  const technical = `<details class="audit-technical"><summary>${t("Technische Audit-Daten (JSON)", "Technical audit data (JSON)")}</summary><pre id="approval-audit-raw"></pre></details>`;
  const auditTrail = `<section id="approval-audit" aria-labelledby="approval-audit-title" hidden>
<h3 id="approval-audit-title">${decision ? t("Prüf- und Freigabeverlauf", "Review and approval history") : "Audit-Trail"}</h3>
<p>${decision ? t("Die Ereignisse werden in Prozessreihenfolge angezeigt. Technische Prüfdaten können bei Bedarf eingeblendet werden.", "Events are displayed in workflow order. Technical review data can be shown when needed.")
    : t("Alle protokollierten Schritte, gruppiert nach Check-in, Analyse, Freigabe, Signierung und Download. Jede Phase lässt sich aufklappen und zeigt Zeitpunkt, ausführende Person oder Systemdienst und Ergebnis.", "All recorded steps, grouped by check-in, analysis, approval, signing and download. Expand each phase to see its time, actor or system service, and outcome.")}</p>
<ol id="approval-audit-events" class="audit-timeline"></ol>
${decision ? technical : ""}
</section>`;
  const results = `<section id="approval-results" aria-label="${t("Statische Analyse und KI-Analyse", "Static analysis and AI analysis")}"></section>`;
  return `<section id="approval-console" data-mode="${mode}"><h2>${decision ? t("Ausstehende Freigaben", "Pending approvals") : t("Alle Check-ins und Freigaben", "All check-ins and approvals")}</h2>
<p>${decision ? t("Angezeigt werden nur Check-ins, die nach der konfigurierten Freigaberegel auf Approval oder Deny warten. Der Slider in der Administration bestimmt, welche Risikostufen ein manuelles Approval benoetigen. Beide Entscheidungen werden dauerhaft auditiert.", "Only check-ins awaiting approval or denial under the configured approval rule are displayed. The Administration slider determines which risk levels require manual approval. Both decisions are permanently audited.")
    : t("Jeder Check-in kann ausgewählt werden. Über die Suche lassen sich Dateien nach Namen oder Audit-GUID finden. Nur Lesezugriff; keine Freigabe oder Signierung.", "Select any check-in. Search for files by name or audit GUID. Read-only access; no approval or signing.")}</p>
${decision ? "" : `<form id="approval-search" role="search" class="approval-search">
<label for="approval-search-input">${t("Datei suchen (Dateiname oder Teil davon, alternativ Audit-GUID)", "Find a file (full or partial filename, or audit GUID)")}</label>
<div class="approval-search-row"><input id="approval-search-input" type="search" maxlength="204" autocomplete="off" disabled>
<button id="approval-search-submit" type="submit" disabled>${t("Suchen", "Search")}</button>
<button id="approval-search-reset" type="button" disabled>${t("Alle anzeigen", "Show all")}</button></div>
</form>`}
<label for="approval-selection">${t("Check-in auswaehlen (Datum, Dateiname und Freigabestatus)", "Select check-in (date, filename and approval status)")}</label>
<select id="approval-selection" disabled><option value="" disabled selected>${t("Check-in auswaehlen", "Select check-in")}</option></select>
<button id="approval-refresh" type="button" disabled>${t("Aktualisieren", "Refresh")}</button>
<button id="approval-more" type="button" disabled>${t("Weitere laden", "Load more")}</button>
<p id="approval-message" role="status" aria-live="polite"></p>
${decision ? `<label for="approval-comment">${t("Begruendung", "Reason")}</label><textarea id="approval-comment" maxlength="2000" required></textarea>
<button id="approval-approve" type="button" disabled>${t("Approval und Signierung beauftragen", "Approve and request signing")}</button>
<button id="approval-deny" type="button" disabled>Deny</button>
<dialog id="approval-warning" aria-labelledby="approval-warning-title" aria-describedby="approval-warning-text">
<h3 id="approval-warning-title">${t("Warnung: Analyse unvollstaendig", "Warning: incomplete analysis")}</h3>
<p id="approval-warning-text"></p>
<p>${t("Ohne vollstaendige Analyse kann ein Sicherheitsrisiko unentdeckt bleiben. Die Bestaetigung wird mit der Freigabe dauerhaft auditiert.", "Incomplete analysis may leave a security risk undetected. Your confirmation is permanently audited with the approval.")}</p>
<div class="dialog-actions"><button id="approval-warning-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
<button id="approval-warning-continue" type="button">${t("Trotzdem freigeben und signieren", "Approve and sign anyway")}</button></div>
</dialog>
${results}
${auditTrail}` : `${auditTrail}
<h3 id="approval-results-title" hidden>${t("Ergebnisse im Detail", "Detailed results")}</h3>
${results}
<section id="approval-technical" hidden>${technical}</section>`}</section>`;
}

export function cloudPage(page: CloudPage, roles: CloudActor["roles"], siteTitle: string, _asyncAnalysis = false, language: Language = "de"): string {
  const t = createTranslator(language);
  const allowed = pagesForRoles(roles);
  if (!allowed.includes(page)) throw new AuthorizationError("Diese Seite ist nicht freigegeben.");
  const title = rolePages.find(entry => entry.path === page)!.label;
  const controls = page === "/admin"
    ? renderAdministrationPage(language)
    : page === "/approvals"
    ? submissionConsole("approval", language)
    : page === "/check-in" ? `
<div role="tablist" aria-label="Requestor">
<button id="check-in-tab" type="button" role="tab" aria-selected="true" aria-controls="check-in-panel" tabindex="0">Check-in</button>
<button id="submission-status-tab" type="button" role="tab" aria-selected="false" aria-controls="submission-status-panel" tabindex="-1">${t("Status und Sicherheitsbewertung", "Status and security rating")}</button>
</div>
<div class="requestor-layout">
<div class="check-in-content">
<section id="check-in-panel" role="tabpanel" aria-labelledby="check-in-tab">
<section aria-label="${t("Signatur anfordern", "Request signature")}">
<h2>${t("Datei einreichen", "Submit a file")}</h2><p id="limits">${t("UTF-8: .ps1, .psm1, .psd1, .java, .py oder .js. Kein Code wird ausgefuehrt.", "UTF-8: .ps1, .psm1, .psd1, .java, .py or .js. No code is executed.")}</p>
<label for="file">${t("Datei auswaehlen", "Select file")}</label><input id="file" type="file" accept=".ps1,.psm1,.psd1,.java,.py,.js">
<p id="file-path" role="status" aria-live="polite" hidden></p>
<label for="description">${t("Beschreibung", "Description")}</label><textarea id="description" rows="5" maxlength="${MAX_DESCRIPTION_LENGTH}" required></textarea>
<label for="department">${t("Abteilung", "Department")}</label><input id="department" type="text" maxlength="${MAX_DEPARTMENT_LENGTH}" required>
<button id="submit" type="button" disabled>Upload</button>
<p id="upload-message" role="status" aria-live="polite"></p>
<p>${t("Ein Upload erzeugt eine neue Audit-GUID. Bei Fehlern oder Timeouts nicht blind erneut hochladen.", "Each upload creates a new audit GUID. Do not blindly upload again after errors or timeouts.")}</p>
</section>
</section>
<section id="submission-status-panel" role="tabpanel" aria-labelledby="submission-status-tab" hidden>
<label for="check-in-selection">${t("Check-in auswaehlen (Datum und Dateiname)", "Select check-in (date and filename)")}</label>
<div class="submission-selection">
<select id="check-in-selection" disabled><option value="" disabled selected>${t("Check-in auswaehlen", "Select check-in")}</option></select>
<a id="signed-download" role="link" aria-disabled="true" tabindex="-1" aria-describedby="download-message">Download</a>
</div>
<a id="original-download" hidden aria-disabled="true" tabindex="-1">${t("Originaldatei herunterladen", "Download original file")}</a>
<p id="download-message" role="status" aria-live="polite">${t("waiting for signature", "waiting for signature")}</p>
<p>${t("PowerShell: Authenticode. Python, Java und JavaScript: Originaldatei plus separate .sig.json-Signaturdatei.\nDie separate Signatur muss vor Verwendung explizit geprueft werden; keine automatische Laufzeitpruefung.",
  "PowerShell: Authenticode. Python, Java and JavaScript: original file plus a separate .sig.json signature file. The detached signature must be explicitly verified before use; there is no automatic runtime verification.")}</p>
<button id="more-history" type="button" hidden disabled>${t("Weitere laden", "Load more")}</button>
<input id="guid" type="hidden">
<section class="workflow horizontal-workflow" aria-labelledby="workflow-title">
<h2 id="workflow-title">Status</h2>
<p>${t("Status des ausgewählten Check-in", "Status of the selected check-in")}</p>
<div class="workflow-scroll" role="region" aria-label="${t("Prozessstatus", "Workflow status")}" tabindex="0">
<ol class="workflow-steps" aria-live="polite">${checkInStages.map((stage, index) =>
    `<li data-stage="${stage.key}" data-state="pending"><span class="step-number" aria-hidden="true">${index + 1}</span><div><strong>${t(stage.label, stage.englishLabel)}</strong><span class="step-status">${index === 0 ? t("Bereit zum Upload", "Ready to upload") : t("Noch nicht gestartet", "Not started")}</span></div></li>`).join("")}</ol>
</div>
</section>
<div class="submission-details">
<div class="submission-detail"><label for="requestor">${t("Signatur-Anforderer:", "Signature requestor:")}</label><input id="requestor" type="text" readonly aria-readonly="true"></div>
<div class="submission-detail"><label for="submission-department">${t("Abteilung:", "Department:")}</label><input id="submission-department" type="text" readonly aria-readonly="true"></div>
<label for="submission-description">${t("Beschreibung:", "Description:")}</label><textarea id="submission-description" rows="5" readonly aria-readonly="true"></textarea>
</div>
<p id="status-message" role="status" aria-live="polite" hidden></p>
<section id="assessment-summary" aria-labelledby="assessment-title" aria-live="polite" hidden>
<h2 id="assessment-title">${t("Sicherheitsbewertung", "Security rating")}</h2>
<p id="assessment-risk"></p><p id="assessment-description"></p><p id="assessment-reasoning"></p>
<p>${t("Statische Analyse und KI-Analyse, keine Sicherheitsgarantie und kein Ausfuehrungs- oder Penetrationstest.", "Static analysis and AI analysis; not a security guarantee, execution test or penetration test.")}</p>
</section>
<details class="audit-technical"><summary>${t("Audit-Trail und technische Statusdaten (JSON)", "Audit trail and technical status data (JSON)")}</summary><pre id="output" role="status" aria-live="polite"></pre></details>
</section>
</div>
</div>`
    : submissionConsole("audit", language);
  return renderLayout({
    title, currentPath: page, siteTitle, language,
    navigation: rolePages.filter(entry => allowed.includes(entry.path)),
    authentication: `
<p id="identity">${t("Entra-Anmeldung bestaetigt. Berechtigungen werden geprueft.", "Entra sign-in confirmed. Checking permissions.")}</p>
`,
    content: `<h1>${title}</h1>
${controls}
${page === "/check-in" ? "" : '<pre id="output" role="status" aria-live="polite"></pre>'}`,
    script: "/pilot.js",
  });
}
