import cors from "cors";
import express, { type Request } from "express";
import { fileURLToPath } from "node:url";
import { createChecksumRouter, createLocalTestRouter } from "./checksum.js";
import { type SubmissionSimulation } from "./submission-simulation.js";
import { UnavailableAuditStore, type AuditStore } from "./data/audit-store.js";
import { renderPage, stylesheet } from "./pages.js";
import { createApprovalRouter } from "./approval-routes.js";
import { createCloudRouter, cloudPage, type CloudRuntime } from "./cloud/routes.js";
import { AuthenticationError, AuthorizationError, readAppServiceIdentity, pageForRoles, pagesForRoles, type CloudActor } from "./cloud/auth.js";
import { rolePages } from "./navigation.js";
import { renderLayout } from "./layout.js";
import { isLanguage, languageFromCookie, type Language } from "./i18n.js";
import { readBrandingImage } from "./branding.js";

export interface AppDependencies {
  auditStore?: AuditStore;
  uiOrigin?: string;
  localUploadTest?: boolean;
  simulation?: SubmissionSimulation;
  cloud?: CloudRuntime;
  siteTitle?: string;
  brandingDirectory?: string;
}

/**
 * Assemble, but do not listen on, the HTTP application. Injected cloud adapters
 * keep tests offline; local simulation must never coexist with trusted cloud identity.
 */
export function createApp(dependencies: AppDependencies = {}) {
  if (dependencies.cloud && (dependencies.localUploadTest || dependencies.simulation)) {
    throw new Error("Cloud-Pilot und lokale Testmodi duerfen nicht gemeinsam laufen.");
  }
  if (dependencies.simulation && dependencies.localUploadTest !== true) {
    throw new Error("Simulation erfordert den expliziten lokalen Upload-Testmodus.");
  }
  const auditStore = dependencies.auditStore ?? new UnavailableAuditStore();
  const app = express();
  app.disable("x-powered-by");
  app.use((_request, response, next) => {
    response.set({
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
      "Content-Security-Policy": dependencies.cloud
        ? "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self' https://login.microsoftonline.com; frame-src 'self' https://login.microsoftonline.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        : "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    });
    next();
  });
  app.use(cors({ origin: dependencies.uiOrigin ?? false }));
  const languages = new WeakMap<Request, Language>();
  app.use((request, response, next) => {
    let language = languageFromCookie(request.get("cookie"));
    if (request.method === "GET" && request.query.lang !== undefined) {
      if (!isLanguage(request.query.lang)) {
        response.status(400).json({ error: "invalid_language", message: "Supported interface languages: de, en." });
        return;
      }
      language = request.query.lang;
      response.cookie("ui-language", language, {
        httpOnly: true, sameSite: "lax", secure: dependencies.cloud !== undefined,
        maxAge: 365 * 24 * 60 * 60 * 1000, path: "/",
      });
    }
    languages.set(request, language);
    next();
  });

  app.get("/healthz", (_request, response) => {
    response.status(200).json({ status: "ok" });
  });

  app.get("/readyz", async (_request, response) => {
    if (dependencies.cloud) {
      const [ready, authorization, administration, signingWorkflow] = await Promise.all([
        dependencies.cloud.service.isReady(), dependencies.cloud.groups.isReady(),
        dependencies.cloud.administration?.isReady() ?? true,
        dependencies.cloud.releases?.isReady() ?? true,
      ]);
      response.status(ready && authorization && administration && signingWorkflow ? 200 : 503).json({
        status: ready && authorization && administration && signingWorkflow ? "pilot_ready" : "not_ready", mode: "cloud-pilot",
        checks: { authentication: true, authorization, blobAndFoundry: ready, staticScanners: false, signing: false,
          ...(dependencies.cloud.administration ? { administration } : {}),
          ...(dependencies.cloud.releases ? { signingWorkflow } : {}) },
      });
      return;
    }
    let auditReady = false;
    try {
      auditReady = await auditStore.isReady();
    } catch {
      auditReady = false;
    }
    // These integrations deliberately cannot be enabled through configuration alone.
    const checks = { authentication: false, github: false, audit: auditReady };
    response.status(503).json({ status: "not_ready", checks });
  });

  if (dependencies.cloud) {
    const cloud = dependencies.cloud;
    const rolesByRequest = new WeakMap<Request, CloudActor["roles"]>();
    app.use(async (request, response, next) => {
      if (request.path === "/api" || request.path.startsWith("/api/")) { next(); return; }
      try {
        // Only App Service strips caller-supplied identity headers and injects verified claims.
        if (!cloud.platformAuthentication) throw new AuthenticationError("Website-Anmeldung erfordert App Service Easy Auth.");
        const objectId = readAppServiceIdentity(request.get("x-ms-client-principal"), cloud.config.tenantId);
        const roles = await cloud.groups.getRoles(objectId);
        const allowed = pagesForRoles(roles);
        const path = request.path.toLowerCase().replace(/\/+$/, "");
        if (rolePages.some(page => page.path === path) && !allowed.some(page => page === path)) {
          throw new AuthorizationError("Diese Seite ist fuer Ihre aktuelle Rolle nicht freigegeben.");
        }
        rolesByRequest.set(request, roles);
        next();
      } catch (error) {
        if (error instanceof AuthenticationError || error instanceof AuthorizationError) {
          console.warn("Website-Zugriff verweigert.", error.message, {
            path: request.path,
            principalPresent: Boolean(request.get("x-ms-client-principal")),
            principalLength: request.get("x-ms-client-principal")?.length ?? 0,
            providerPresent: Boolean(request.get("x-ms-client-principal-idp")),
          });
          response.status(error instanceof AuthorizationError ? 403 : 401).json({ error: "access_denied", message: error.message });
        } else {
          console.error("Website-Gruppenpruefung fehlgeschlagen.", error instanceof Error ? error.message : "Unbekannter Fehler");
          response.status(503).json({ error: "authorization_unavailable", message: "Gruppenmitgliedschaft nicht verifizierbar." });
        }
      }
    });
    app.get("/pilot-config", (_request, response) => {
      response.json({ tenantId: cloud.config.tenantId, clientId: cloud.config.clientId, maxCodeCharacters: cloud.config.maxCodeCharacters });
    });
    app.get("/", (request, response) => { response.redirect(pageForRoles(rolesByRequest.get(request)!)); });
    app.get(["/pilot", ...rolePages.map(page => page.path)], (request, response) => {
      const roles = rolesByRequest.get(request)!;
      const path = request.path.toLowerCase().replace(/\/+$/, "");
      const selected = pagesForRoles(roles).find(page => page === path) ?? pageForRoles(roles);
      response.type("html").send(cloudPage(selected, roles, cloud.config.siteTitle, cloud.service.asyncPowerShellAnalysis, languages.get(request)));
    });
    app.get("/silent-redirect", (_request, response) => {
      response.set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'");
      response.type("html").send(renderLayout({
        title: "Entra callback", currentPath: "/silent-redirect", content: "", navigation: [],
        siteTitle: cloud.config.siteTitle,
      }));
    });
    app.get("/pilot.js", (_request, response) => {
      response.sendFile(fileURLToPath(new URL("../public/pilot.js", import.meta.url)));
    });
    app.use("/api", createCloudRouter(cloud));
  }

  if (dependencies.localUploadTest === true) {
    app.use("/api/test/checksum", createChecksumRouter());
    if (dependencies.simulation) {
      const simulation = dependencies.simulation;
      app.use("/api/test/approvals", createApprovalRouter(simulation));
      app.get("/approvals.js", (_request, response) => {
        response.sendFile(fileURLToPath(new URL("../../public/approvals.js", import.meta.url)));
      });
      app.use("/api/test/submissions", createChecksumRouter(simulation));
      const auditRouter = createLocalTestRouter();
      auditRouter.get("/", async (_request, response) => {
        try {
          response.json({ mode: "simulation", persistent: false, events: await simulation.listAudit() });
        } catch (error) {
          console.error("Simulations-Audit konnte nicht gelesen werden.", error);
          response.status(503).json({ error: "audit_unavailable", message: "Simulations-Audit nicht lesbar." });
        }
      });
      app.use("/api/test/audit", auditRouter);
      app.get("/simulation-audit.js", (_request, response) => {
        response.sendFile(fileURLToPath(new URL("../../public/simulation-audit.js", import.meta.url)));
      });
    }
    app.get("/checksum.js", (_request, response) => {
      response.sendFile(fileURLToPath(new URL("../../public/checksum.js", import.meta.url)));
    });
  }

  // Operations outside the explicit cloud pilot remain unavailable.
  app.use("/api", (_request, response) => {
    response.status(503).json({
      error: "production_not_configured",
      message: "Anmeldung, Autorisierung, GitHub-Upload und unveränderliche Auditierung sind noch nicht implementiert."
    });
  });
  app.use("/auth", (_request, response) => {
    response.status(503).json({
      error: "authentication_not_configured",
      message: "Microsoft-Entra-Anmeldung ist noch nicht implementiert."
    });
  });
  app.get(["/", "/check-in"], (request, response) => {
    response.type("html").send(renderPage("check-in", dependencies.localUploadTest === true, dependencies.simulation !== undefined, dependencies.siteTitle, languages.get(request)));
  });
  app.get("/audit", (request, response) => {
    response.type("html").send(renderPage("audit", false, dependencies.simulation !== undefined, dependencies.siteTitle, languages.get(request)));
  });
  app.get("/approvals", (request, response) => {
    response.type("html").send(renderPage("approvals", false, dependencies.simulation !== undefined, dependencies.siteTitle, languages.get(request)));
  });
  app.get("/language.js", (_request, response) => {
    response.sendFile(fileURLToPath(new URL("../public/language.js", import.meta.url)));
  });
  app.get("/styles.css", async (_request, response) => {
    try {
      const background = await readBrandingImage(dependencies.brandingDirectory, "background");
      response.type("css").send(stylesheet + (background
        ? '\n:root { background-image: url("/branding/background"); background-size: cover; background-position: center; background-attachment: fixed; }\n' : ""));
    } catch (error) {
      console.error("Hintergrundbild nicht lesbar.", error);
      response.status(503).json({ error: "branding_unavailable", message: "Hintergrundbild nicht lesbar." });
    }
  });
  app.get(["/yeti-logo.png", "/branding/background"], async (request, response) => {
    try {
      const name = request.path === "/yeti-logo.png" ? "logo" : "background";
      const image = await readBrandingImage(dependencies.brandingDirectory, name);
      if (image) { response.type(image.contentType).send(image.bytes); return; }
      if (name === "logo") response.sendFile(fileURLToPath(new URL("../public/yeti-logo.png", import.meta.url)));
      else response.status(404).json({ error: "not_found" });
    } catch (error) {
      console.error("Branding-Bild nicht lesbar.", error);
      response.status(503).json({ error: "branding_unavailable", message: "Branding-Bild nicht lesbar." });
    }
  });
  app.use((_request, response) => {
    response.status(404).json({ error: "not_found" });
  });
  return app;
}
