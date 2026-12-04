/*!
 * Shared DE/EN language switcher. Edit src/browser/language.ts, then run
 * npm run build to regenerate dist/public/language.js; do not edit the bundle.
 *
 * Translation uses the language rendered on <html>, not the browser locale.
 * Pages without the shared header need no language-switch initialization.
 * Selecting the active language is a no-op, so unsaved form data is preserved.
 * A real switch first asks for confirmation in the current interface language.
 * Only the "lang" query parameter changes; the path, other parameters and URL
 * fragment survive. A full navigation lets the server render translated HTML
 * and persist the selected language in its cookie; this is not DOM-only
 * translation. This comment is preserved in the generated browser bundle.
 */
import { isLanguage, translate as t } from "../i18n.js";

export { t as translate };

const selector = document.getElementById("ui-language");
if (selector instanceof HTMLDivElement) {
  selector.querySelectorAll<HTMLButtonElement>("button[data-language]").forEach(button => {
    button.addEventListener("click", () => {
      const language = button.dataset.language;
      if (!isLanguage(language)) throw new Error("Unsupported interface language.");
      if (language === document.documentElement.lang) return;
      if (!window.confirm(t(
        "Die Seite wird beim Sprachwechsel neu geladen. Nicht gespeicherte Eingaben gehen verloren. Sprache wechseln?",
        "Changing language reloads the page. Unsaved entries will be lost. Change language?",
      ))) {
        return;
      }
      const url = new URL(window.location.href);
      url.searchParams.set("lang", language);
      window.location.assign(url.href);
    });
  });
}
