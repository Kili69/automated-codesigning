import { z } from "zod";
import { applicationVersion } from "./version.js";
import { createTranslator, type Language } from "./i18n.js";

export const siteTitleSchema = z.string().trim().min(1).max(100)
  .refine(value => !/[\u0000-\u001f\u007f]/.test(value), "Website-Titel darf keine Steuerzeichen enthalten.");
export const defaultSiteTitle = "Automated Code signature";

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]!);
}

export interface NavigationLink { path: string; label: string }

export function renderLayout(options: {
  title: string;
  content: string;
  navigation: readonly NavigationLink[];
  currentPath: string;
  siteTitle?: string;
  authentication?: string;
  script?: string;
  language?: Language;
}): string {
  const siteTitle = siteTitleSchema.parse(options.siteTitle ?? defaultSiteTitle);
  const language = options.language ?? "de";
  const t = createTranslator(language);
  return `<!doctype html>
<html lang="${language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(siteTitle)} - ${escapeHtml(options.title)}</title>
<link rel="stylesheet" href="/styles.css"></head>
<body data-page="${escapeHtml(options.currentPath)}">
<header class="site-header"><div class="header-top"><div class="site-brand"><strong class="site-title">${escapeHtml(siteTitle)}</strong></div>
<div class="account-menu" aria-label="${t("Anmeldung", "Account")}">${options.authentication ?? `<span>${t("Lokaler Modus, nicht angemeldet", "Local mode, not signed in")}</span>`}
<div id="ui-language" class="language-switch" role="group" aria-label="${t("Sprache der Oberflaeche", "Interface language")}">
<button type="button" data-language="de" lang="de" aria-label="Deutsch" aria-pressed="${language === "de"}">DE</button>
<button type="button" data-language="en" lang="en" aria-label="English" aria-pressed="${language === "en"}">EN</button>
</div>
</div></div>
<nav id="navigation" aria-label="${t("Hauptnavigation", "Main navigation")}">${options.navigation.map(link =>
    `<a href="${escapeHtml(link.path)}"${link.path === options.currentPath ? ' aria-current="page"' : ""}>${escapeHtml(link.label)}</a>`).join("")}</nav></header>
<main>${options.content}</main>
<footer><span>${escapeHtml(siteTitle)}</span><span class="footer-version"><img class="yeti-logo" src="/yeti-logo.png" alt="Logo" width="40" height="40"><span id="application-version">Version ${applicationVersion}</span></span></footer>
<script type="module" src="/language.js"></script>
${options.script ? `<script type="module" src="${escapeHtml(options.script)}"></script>` : ""}
</body></html>`;
}
