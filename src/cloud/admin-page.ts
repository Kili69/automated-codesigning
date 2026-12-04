import { createTranslator, type Language } from "../i18n.js";
import { scannerNames } from "../scanner-models.js";

export function renderAdministrationPage(language: Language = "de"): string {
  const t = createTranslator(language);
  const certificateNameHelp = t("Auch Leerzeichen, Umlaute und Sonderzeichen sind erlaubt, keine Steuerzeichen. Die technische Key-Vault-Kennung wird intern vergeben.",
    "Spaces, accented letters and special characters are allowed; control characters are not. The technical Key Vault identifier is assigned internally.");
  const signingModes = [
    ["manual", t("Manuelles Approval", "Manual approval"),
      t("Jeder Upload benötigt ein manuelles Approval.", "Every upload requires manual approval.")],
    ["low", t("Geringes Risiko", "Low risk"),
      t("Nur Dateien ohne erkanntes Risiko werden automatisch signiert. Geringes, mittleres und hohes Risiko benötigen ein Approval.",
        "Only files with no detected risk are signed automatically. Low, medium and high risk require approval.")],
    ["medium", t("Mittleres Risiko", "Medium risk"),
      t("Dateien ohne oder mit geringem Risiko werden automatisch signiert. Mittleres und hohes Risiko benötigen ein Approval.",
        "Files with no or low risk are signed automatically. Medium and high risk require approval.")],
    ["high", t("Hohes Risiko", "High risk"),
      t("Nur Dateien mit hohem Risiko benötigen ein Approval. Kein, geringes und mittleres Risiko erlauben automatische Signierung.",
        "Only files with high risk require approval. No, low and medium risk allow automatic signing.")],
    ["none", t("Kein Approval", "No approval"),
      t("Alle vollständig erfolgreich analysierten Dateien werden automatisch signiert, auch bei hohem Risiko.",
        "All files with fully successful analyses are signed automatically, including high risk.")],
  ];
  const groupSearch = (role: string) => `
<label for="admin-${role}-id">${t("Gruppenname oder Objekt-ID", "Group name or object ID")}</label>
<input id="admin-${role}-id" maxlength="256" autocomplete="off">
<button id="admin-${role}-search" type="button">${t("Gruppe suchen", "Find group")}</button>`;
  return `
<section id="admin-management" hidden>
<p>${t("Nur aktive Azure Owner/Contributor der Lösungs-RG dürfen diese Einstellungen ändern.\nGruppenmitglieder werden nicht verändert. Administration allein erlaubt keinen Check-in, kein Approval und keinen Audit-Zugriff.",
  "Only active Azure Owners/Contributors of the solution resource group may change these settings. Group memberships are not modified. Administration alone does not permit check-ins, approvals or audit access.")}</p>
<div role="tablist" aria-label="${t("Administration", "Administration")}">
${[["general", t("Allgemein", "General")], ["certificates", t("Zertifikate", "Certificates")],
  ["groups", t("Gruppen", "Groups")], ["analysis", t("Analyse", "Analysis")],
  ["operations", t("Betriebsprotokoll", "Operational logs")]].map(([id, label], index) =>
    `<button id="admin-${id}-tab" type="button" role="tab" aria-controls="admin-${id}-panel" aria-selected="${index === 0}" tabindex="${index === 0 ? 0 : -1}">${label}</button>`).join("")}
</div>
<div id="admin-operations-panel" role="tabpanel" aria-labelledby="admin-operations-tab" hidden>
<h2>${t("Betriebsprotokoll", "Operational logs")}</h2>
<p>${t("Zentrale Betriebsereignisse aus Azure Log Analytics für Web, Analyse, Signaturdienst und Scanner-Updates. Neue Einträge können einige Minuten verzögert erscheinen. Das Signatur-Audit im Storage bleibt davon unabhängig.",
  "Central operational events from Azure Log Analytics for web, analysis, signer and scanner updates. New entries can take a few minutes to appear. The signing audit in storage remains independent.")}</p>
<p>${t("Es werden keine Quelldateien, E-Mail-Adressen, Zugangsdaten oder rohen Scanner-Ausgaben angezeigt. Vorgangs- und Build-IDs helfen bei der Zuordnung zu Audit und Azure.",
  "Source files, email addresses, credentials and raw scanner output are not displayed. Operation and build IDs help correlate events with audit and Azure.")}</p>
<div class="admin-log-filters">
<div><label for="admin-logs-hours">${t("Zeitraum", "Time range")}</label>
<select id="admin-logs-hours"><option value="1">${t("Letzte Stunde", "Last hour")}</option><option value="6">${t("Letzte 6 Stunden", "Last 6 hours")}</option>
<option value="24" selected>${t("Letzte 24 Stunden", "Last 24 hours")}</option><option value="168">${t("Letzte 7 Tage", "Last 7 days")}</option></select></div>
<div><label for="admin-logs-component">${t("Komponente", "Component")}</label>
<select id="admin-logs-component"><option value="all">${t("Alle", "All")}</option><option value="web">Web</option><option value="analysis">${t("Analyse", "Analysis")}</option>
<option value="signer">${t("Signaturdienst", "Signer")}</option><option value="scanners">${t("Scanner-Updates", "Scanner updates")}</option></select></div>
<div><label for="admin-logs-severity">${t("Schweregrad", "Severity")}</label>
<select id="admin-logs-severity"><option value="all">${t("Alle", "All")}</option><option value="info">${t("Information", "Information")}</option>
<option value="warning">${t("Warnung", "Warning")}</option><option value="error">${t("Fehler", "Error")}</option></select></div>
<div><label for="admin-logs-correlation">${t("Vorgangs- oder Einreichungs-ID (optional)", "Operation or submission ID (optional)")}</label>
<input id="admin-logs-correlation" maxlength="36" autocomplete="off"></div>
</div>
<button id="admin-logs-refresh" type="button" disabled>${t("Protokoll aktualisieren", "Refresh logs")}</button>
<p id="admin-logs-message" role="status" aria-live="polite"></p>
<table><thead><tr><th scope="col">${t("Zeitpunkt", "Time")}</th><th scope="col">${t("Komponente", "Component")}</th>
<th scope="col">${t("Schweregrad", "Severity")}</th><th scope="col">${t("Ereignis", "Event")}</th><th scope="col">${t("Zuordnung", "Correlation")}</th></tr></thead>
<tbody id="admin-logs-rows"></tbody></table>
</div>
<div id="admin-groups-panel" role="tabpanel" aria-labelledby="admin-groups-tab" hidden>
<section aria-labelledby="admin-access-title">
<h2 id="admin-access-title">${t("Berechtigte Entra-Gruppen", "Authorized Entra groups")}</h2>
<p>${t(`Bis zu zehn Sicherheitsgruppen je Rolle; verschachtelte Mitgliedschaften zählen.
Code-Signing Requestor reichen Dateien ein, Approver entscheiden ausstehende Freigaben, Auditoren sehen alle Check-ins und Freigaben.
Einer Code-Signing-Requestor-Gruppe kann ein Signaturzertifikat zugeordnet werden; ohne Zuordnung wird das gültige Zertifikat mit der längsten Laufzeit verwendet.
Ist ein zugeordnetes Zertifikat abgelaufen, werden Check-in und Approval abgebrochen, bis das Zertifikat erneuert und neu zugeordnet ist.
Eine leere Liste sperrt die jeweilige Rolle. Hinzufügen und Entfernen werden sofort gespeichert und auditiert.`,
  "Up to ten security groups per role; nested memberships count. Code-Signing Requestors submit files, Approvers decide pending requests, and Auditors view all check-ins and approvals. A signing certificate may be assigned to a Requestor group; otherwise the valid certificate with the latest expiry is used. If an assigned certificate has expired, check-ins and approvals are blocked until it is renewed and reassigned. An empty list disables the role. Additions and removals are saved and audited immediately.")}</p>
<p>${t("Objekt-ID direkt eingeben oder nach mindestens zwei Zeichen des Namensanfangs suchen. Bei mehreren Treffern die Gruppe im Dialog anhand von Name und Objekt-ID auswählen und danach hinzufügen.",
  "Enter an object ID directly or search using at least two characters from the start of the name. If there are multiple matches, select the group by name and object ID in the dialog, then add it.")}</p>
<div class="admin-columns">
<section><h3>Code-Signing Requestor</h3>
<label for="admin-requestor-list">${t("Gespeicherte Code-Signing-Requestor-Gruppen", "Saved Code-Signing Requestor groups")}</label><select id="admin-requestor-list" size="5"></select>
<button id="admin-requestor-remove" type="button" disabled>${t("Ausgewählte Gruppe entfernen", "Remove selected group")}</button>
<label for="admin-requestor-certificate">${t("Signaturzertifikat der ausgewählten Gruppe", "Signing certificate for the selected group")}</label>
<select id="admin-requestor-certificate" disabled><option value="">${t("Standard: Zertifikat mit der längsten Laufzeit", "Default: certificate with the latest expiry")}</option></select>
<button id="admin-requestor-certificate-save" type="button" disabled>${t("Zertifikatszuordnung speichern", "Save certificate assignment")}</button>
${groupSearch("requestor")}
<button id="admin-requestor-add" type="button">${t("Code-Signing-Requestor-Gruppe hinzufügen", "Add Code-Signing Requestor group")}</button></section>
<section><h3>Approver</h3>
<label for="admin-approver-list">${t("Gespeicherte Approver-Gruppen", "Saved Approver groups")}</label><select id="admin-approver-list" size="5"></select>
<button id="admin-approver-remove" type="button" disabled>${t("Ausgewählte Gruppe entfernen", "Remove selected group")}</button>
${groupSearch("approver")}
<button id="admin-approver-add" type="button">${t("Approver-Gruppe hinzufügen", "Add Approver group")}</button></section>
<section><h3>Auditor</h3>
<label for="admin-auditor-list">${t("Gespeicherte Auditor-Gruppen", "Saved Auditor groups")}</label><select id="admin-auditor-list" size="5"></select>
<button id="admin-auditor-remove" type="button" disabled>${t("Ausgewählte Gruppe entfernen", "Remove selected group")}</button>
${groupSearch("auditor")}
<button id="admin-auditor-add" type="button">${t("Auditor-Gruppe hinzufügen", "Add Auditor group")}</button></section>
</div>
<button id="admin-access-reload" type="button">${t("Gruppen neu laden", "Reload groups")}</button>
<p id="admin-access-message" role="status" aria-live="polite"></p>
</section>
<dialog id="admin-group-dialog" aria-labelledby="admin-group-title" aria-describedby="admin-group-message">
<form id="admin-group-form"><h2 id="admin-group-title">${t("Entra-Gruppe auswählen", "Select an Entra group")}</h2>
<p id="admin-group-message" data-admin-message role="status"></p>
<fieldset class="admin-group-options"><legend>${t("Passende Sicherheitsgruppen", "Matching security groups")}</legend>
<div id="admin-group-choices"></div></fieldset>
<button id="admin-group-select" type="submit" disabled>${t("Auswahl übernehmen", "Use selected group")}</button>
<button id="admin-group-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
</form></dialog>
</div>
<div id="admin-analysis-panel" role="tabpanel" aria-labelledby="admin-analysis-tab" hidden>
<section aria-labelledby="admin-scanners-title">
<h2 id="admin-scanners-title">${t("Updates für statische Scanner", "Static scanner updates")}</h2>
<p>${t("Prüft die neueste stabile Version beim offiziellen Anbieter. Ein Update erstellt und prüft ein neues Analyse-Image in Azure; dabei entstehen Build- und Speicherkosten. Vorhandene Berichte und laufende Analysen behalten ihre Scanner-Version. Während der Aktivierung können neue Check-ins kurzzeitig gesperrt sein.",
  "Checks the latest stable version from the official publisher. Updating builds and verifies a new analysis image in Azure, incurring build and storage costs. Existing reports and running analyses retain their scanner version. New check-ins may be temporarily unavailable during activation.")}</p>
<table><thead><tr><th scope="col">${t("Scanner", "Scanner")}</th><th scope="col">${t("Aktuelle Version", "Current version")}</th>
<th scope="col">${t("Versionsprüfung", "Version check")}</th><th scope="col">${t("Neueste verfügbare Version", "Latest available version")}</th>
<th scope="col">${t("Update", "Update")}</th></tr></thead><tbody>
${scannerNames.map(scanner => `<tr><th scope="row">${scanner}</th><td id="admin-scanner-${scanner}-current">${t("Nicht bestätigt", "Unconfirmed")}</td>
<td><button id="admin-scanner-${scanner}-check" type="button" disabled aria-label="${t(`Für ${scanner} auf Updates prüfen`, `Check ${scanner} for updates`)}">${t("Auf Updates prüfen", "Check for updates")}</button></td>
<td id="admin-scanner-${scanner}-latest" aria-live="polite">${t("Noch nicht geprüft", "Not checked yet")}</td>
<td><button id="admin-scanner-${scanner}-update" type="button" hidden disabled aria-label="${t(`${scanner} aktualisieren`, `Update ${scanner}`)}">${t("Aktualisieren", "Update")}</button>
<p id="admin-scanner-${scanner}-message" role="status"></p></td></tr>`).join("")}
</tbody></table>
<button id="admin-scanners-reload" type="button" disabled title="${t("Lädt installierte Versionen, Update-Berechtigungen und laufende Vorgänge neu. Sucht nicht nach neuen Versionen.",
  "Reloads installed versions, update permissions and ongoing operations. Does not check for new versions.")}">${t("Installierte Versionen und Update-Status neu laden", "Reload installed versions and update status")}</button>
<button id="admin-scanners-resolve" type="button" hidden disabled>${t("Vorgang nach Azure-Prüfung freigeben", "Release operation after checking Azure")}</button>
<p id="admin-scanners-message" role="status" aria-live="polite"></p>
<dialog id="admin-scanners-dialog" aria-labelledby="admin-scanners-confirm-title" aria-describedby="admin-scanners-confirm-text">
<h2 id="admin-scanners-confirm-title">${t("Scanner-Update bestätigen", "Confirm scanner update")}</h2>
<p id="admin-scanners-confirm-text"></p>
<button id="admin-scanners-confirm" type="button">${t("Bestätigen", "Confirm")}</button>
<button id="admin-scanners-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
</dialog>
</section>
<section aria-labelledby="admin-signing-title">
<h2 id="admin-signing-title">${t("Freigabe vor der Signierung", "Approval before signing")}</h2>
<label for="admin-automatic-signing">${t("Automatische Signierung", "Automatic signing")}</label>
<input id="admin-automatic-signing" class="admin-signing-slider" type="range" min="0" max="4" step="1" value="2"
  aria-describedby="admin-signing-description admin-signing-help" aria-valuetext="${t("Nicht bestätigt", "Unconfirmed")}" disabled>
<div class="admin-signing-options" aria-hidden="true">${signingModes.map(([mode, label, description]) =>
    `<span id="admin-signing-option-${mode}" data-description="${description}">${label}</span>`).join("")}</div>
<output id="admin-signing-current" class="admin-signing-current" for="admin-automatic-signing" aria-live="polite">${t("Nicht bestätigt", "Unconfirmed")}</output>
<p id="admin-signing-description">${t("Einstellungen zuerst laden.", "Load the settings first.")}</p>
<p id="admin-signing-help">${t("Grün bedeutet manuelles Approval für jede Datei; Rot erlaubt automatische Signierung aller Risikostufen. Automatische Freigabe setzt immer vollständig erfolgreiche Analysen voraus, auch bei großen Dateien. Fehlgeschlagene oder unvollständige Analysen werden nie automatisch freigegeben. Änderungen werden sofort gespeichert und auditiert und gelten für noch nicht entschiedene Einreichungen. Bereits erteilte Freigaben bleiben bestehen.",
  "Green requires manual approval for every file; red allows automatic signing at every risk level. Automatic approval always requires fully successful analyses, including large files. Failed or incomplete analyses are never automatically approved. Changes are saved and audited immediately and apply to submissions without a decision. Existing approvals remain valid.")}</p>
<p id="admin-signing-message" role="status" aria-live="polite"></p>
</section>
<section aria-labelledby="admin-model-title">
<h2 id="admin-model-title">${t("Sprachmodell für die Sicherheitsanalyse", "Language model for security analysis")}</h2>
<dl class="result-fields" aria-live="polite">
<div><dt>${t("Aktuell eingestelltes Deployment", "Currently configured deployment")}</dt><dd id="admin-model-current-deployment">${t("Nicht bestätigt", "Unconfirmed")}</dd></div>
<div><dt>${t("Aktuelles KI-Modell / Version", "Current AI model / version")}</dt><dd id="admin-model-current-name">${t("Nicht bestätigt", "Unconfirmed")}</dd></div>
<div><dt>${t("Aktuelle Kapazität (Azure-SKU-Einheiten)", "Current capacity (Azure SKU units)")}</dt><dd id="admin-model-current-capacity">${t("Nicht bestätigt", "Unconfirmed")}</dd></div>
</dl>
<p>${t(`Auswahl aus bestehenden Deployments und dem vollständigen Azure-Modellkatalog. Neue Modelle werden nach Kostenbestätigung im konfigurierten Konto bereitgestellt.
Beim Speichern prüft eine kleine Testanfrage ohne Benutzerdatei die erforderlichen Structured Outputs (Azure-Verbrauchskosten).
Die Änderung gilt nur für neue Check-ins. Laufende Analysen, Wiederholungen und vorhandene Berichte behalten ihr zugeordnetes Deployment.`,
  "Choose from existing deployments and the complete Azure model catalog. New models are provisioned in the configured account after cost confirmation. Saving sends a small test request without a user file to verify the required Structured Outputs (Azure usage charges apply). Changes affect only new check-ins. Running analyses, retries and existing reports retain their assigned deployment.")}</p>
<label for="admin-model-deployment">${t("Modell / Version / Deployment oder Bereitstellungs-SKU", "Model / version / deployment or provisioning SKU")}</label>
<select id="admin-model-deployment" disabled></select>
<label for="admin-model-capacity">${t("Modellkapazität (Azure-SKU-Einheiten)", "Model capacity (Azure SKU units)")}</label>
<input id="admin-model-capacity" type="number" min="1" step="1" disabled>
<p>${t("Kapazität für neue und bestehende Deployments. Azure-Grenzen, Kapazitätsschritte und freie Quota werden geprüft. Änderungen können Kosten und Durchsatz verändern und kurzzeitig laufende Anfragen beeinflussen. Ohne bestätigte Metadaten bleibt das Feld gesperrt.",
  "Capacity for new and existing deployments. Azure limits, capacity steps and available quota are validated. Changes may affect costs, throughput and temporarily affect running requests. The field stays disabled without confirmed metadata.")}</p>
<button id="admin-model-capacity-save" type="button" disabled>${t("Kapazität des bestehenden Deployments speichern", "Save existing deployment capacity")}</button>
<button id="admin-model-save" type="button" disabled>${t("Analysemodell bereitstellen, testen und speichern", "Provision, test and save analysis model")}</button>
<button id="admin-model-reload" type="button">${t("Modellkatalog neu laden", "Reload model catalog")}</button>
<p id="admin-model-message" role="status" aria-live="polite"></p>
</section>
</div>
<div id="admin-certificates-panel" role="tabpanel" aria-labelledby="admin-certificates-tab" hidden>
<section aria-labelledby="admin-cert-title">
<h2 id="admin-cert-title">${t("Code-Signing-Zertifikate", "Code-signing certificates")}</h2>
<p>${t("Nach erfolgreichem Import eines gültigen, geschützten Code-Signing-Zertifikats (PFX oder signierte CSR-Antwort) wird der Signaturworkflow automatisch aktiviert. Eine CSR-Erstellung allein aktiviert ihn nicht. Auch bereits freigegebene oder automatisch freigabefähige Dateien können danach signiert werden. Eure interne CA und die Zielsysteme müssen Code-Signing-EKU und Vertrauenskette unterstützen.",
  "Successfully importing a valid, protected code-signing certificate (PFX or signed CSR response) automatically activates the signing workflow. Creating a CSR alone does not activate it. Previously approved or automatically approvable files may then also be signed. Your internal CA and target systems must support the code-signing EKU and trust chain.")}</p>
<button id="admin-csr-open" type="button">${t("Zertifikatsrequest erstellen", "Create certificate request")}</button>
<button id="admin-cert-reload" type="button">${t("Zertifikate aktualisieren", "Refresh certificates")}</button>
<p>${t("Microsoft AD CS: Der Key-Vault-CSR enthält keine Zertifikatsvorlage. Bei Fehler 0x80094801 (CERTSRV_E_NO_CERT_TYPE) den CSR mit expliziter Code-Signing-Vorlage einreichen:",
  "Microsoft AD CS: The Key Vault CSR contains no certificate template. For error 0x80094801 (CERTSRV_E_NO_CERT_TYPE), submit the CSR with an explicit code-signing template:")}</p>
<pre><code>certreq -submit -attrib "CertificateTemplate:CodeSigning" "request.csr" "signed.cer"</code></pre>
<p>${t("CodeSigning durch den internen Namen eurer auf der CA veröffentlichten Vorlage ersetzen (nicht den Anzeigenamen); request.csr durch die heruntergeladene Datei. Die Vorlage muss Code-Signing-EKU und den Betreff aus dem Request erlauben; der einreichende Benutzer benötigt Registrierungsrechte. Nur signed.cer als signierte Antwort hier importieren, nicht den CSR.",
  "Replace CodeSigning with the internal name of your template published on the CA (not its display name), and request.csr with the downloaded file. The template must allow the code-signing EKU and subject supplied in the request; the submitting user needs enrollment permissions. Import only signed.cer here as the signed response, not the CSR.")}</p>
<div class="history-table" tabindex="0" role="region" aria-label="${t("Code-Signing-Zertifikate", "Code-signing certificates")}">
<table><thead><tr><th>Name / Status</th><th>${t("Inhaber", "Subject")}</th><th>${t("Ablauf", "Expiry")}</th><th>${t("SHA-256-Fingerabdruck", "SHA-256 fingerprint")}</th><th>${t("Aktionen", "Actions")}</th></tr></thead>
<tbody id="admin-cert-rows"></tbody></table></div>
<h3>${t("Vorhandenes PFX importieren", "Import an existing PFX")}</h3>
<p>${t("PFX und Passwort werden nur für den Import verarbeitet, nicht in Blob Storage oder Logs gespeichert.\nEine bereits vorhandene PFX-Kopie außerhalb des Vaults bleibt exportierbar und muss gesondert sicher verwahrt werden.",
  "The PFX and password are processed only for import, not stored in Blob Storage or logs. An existing PFX copy outside the vault remains exportable and must be kept secure separately.")}</p>
<label for="admin-pfx-file">${t("PFX-Datei, maximal 512000 Bytes", "PFX file, maximum 512000 bytes")}</label><input id="admin-pfx-file" type="file" accept=".pfx,.p12" required>
<p>${t("Nach der Dateiauswahl prüft ein Dialog zuerst das Kennwort. Erst danach den Zertifikatsnamen eingeben und den Import bestätigen. Bis zum Start des Imports kann abgebrochen werden.",
  "After selecting a file, a dialog verifies the password first. Then enter the certificate name and confirm the import. You can cancel until the import starts.")}</p>
<p id="admin-cert-message" role="status" aria-live="polite"></p>
<p>${t("Löschen deaktiviert das Zertifikat samt zugeordnetem Schlüssel/Secret durch Soft Delete.\n90 Tage Wiederherstellbarkeit und Purge-Schutz; kein endgültiges Löschen über diese Seite.",
  "Deletion disables the certificate and its associated key/secret using soft delete. Recoverable for 90 days with purge protection; permanent deletion is not available on this page.")}</p>
</section>
<section aria-labelledby="admin-timestamp-title">
<h2 id="admin-timestamp-title">${t("Zeitstempel (RFC 3161)", "Timestamps (RFC 3161)")}</h2>
<p>${t(`Mit einem Zeitstempel bleibt eine Signatur auch nach Ablauf des Zertifikats gültig. Ist eine URL eingetragen, wird jede Signatur zusätzlich mit einem Zeitstempel versehen;
ohne URL wird ohne Zeitstempel signiert. Die URL gilt ab dem nächsten Check-in. Beim Speichern wird eine Testanfrage (nur ein Zufalls-Hashwert) an den Server gesendet.
Schlägt der Zeitstempel beim Signieren fehl, wird die Datei trotzdem signiert bereitgestellt und eine Warnung angezeigt.`,
  "A timestamp keeps a signature valid after its certificate expires. If a URL is set, every signature also receives a timestamp; otherwise files are signed without one. The URL applies from the next check-in. Saving sends a test request containing only a random hash to the server. If timestamping fails during signing, the signed file is still provided with a warning.")}</p>
<label for="admin-timestamp-url">${t("URL des Zeitstempelservers (leer = kein Zeitstempel)", "Timestamp server URL (empty = no timestamp)")}</label>
<input id="admin-timestamp-url" type="url" maxlength="2048" autocomplete="off" placeholder="${t("z. B. http://timestamp.digicert.com", "e.g. http://timestamp.digicert.com")}">
<button id="admin-timestamp-save" type="button">${t("Zeitstempelserver speichern", "Save timestamp server")}</button>
<p id="admin-timestamp-message" role="status" aria-live="polite"></p>
</section>
<dialog id="admin-pfx-dialog" aria-labelledby="admin-pfx-title">
<form id="admin-pfx-form" autocomplete="off"><h2 id="admin-pfx-title">${t("PFX-Zertifikat importieren", "Import PFX certificate")}</h2>
<p id="admin-pfx-selected-file"></p>
<div id="admin-pfx-password-step">
<label for="admin-pfx-password">${t("PFX-Passwort", "PFX password")}</label><input id="admin-pfx-password" type="password" maxlength="1024" autocomplete="new-password">
<p>${t("Das Kennwort und das Code-Signing-Zertifikat werden ohne Import geprüft. Bei einem kennwortlosen PFX das Feld leer lassen.", "The password and code-signing certificate are checked without importing. Leave the field empty for a passwordless PFX.")}</p>
</div>
<div id="admin-pfx-name-step" hidden>
<p>${t("Kennwort und Zertifikat erfolgreich geprüft. Jetzt den Namen für den Import festlegen.", "Password and certificate verified successfully. Now choose a name for the import.")}</p>
<label for="admin-pfx-name">${t("Zertifikatsname (1 bis 64 Zeichen, frei wählbar)", "Certificate name (1 to 64 characters, your choice)")}</label><input id="admin-pfx-name" maxlength="64" required disabled aria-describedby="admin-pfx-name-help">
<p id="admin-pfx-name-help">${certificateNameHelp}</p>
</div>
<p id="admin-pfx-message" data-admin-message role="alert"></p>
<button id="admin-pfx-continue" type="submit">${t("Kennwort prüfen", "Verify password")}</button><button id="admin-pfx-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
</form></dialog>
<dialog id="admin-csr-dialog" aria-labelledby="admin-csr-title">
<form id="admin-csr-form"><h2 id="admin-csr-title">${t("Code-Signing-Request", "Code-signing request")}</h2>
<label for="admin-csr-name">${t("Neuer Zertifikatsname (1 bis 64 Zeichen, frei wählbar)", "New certificate name (1 to 64 characters, your choice)")}</label><input id="admin-csr-name" maxlength="64" required aria-describedby="admin-certificate-name-help">
<p id="admin-certificate-name-help">${certificateNameHelp}</p>
<label for="admin-csr-cn">Common Name (CN)</label><input id="admin-csr-cn" maxlength="100" required>
<label for="admin-csr-o">${t("Organisation (O)", "Organization (O)")}</label><input id="admin-csr-o" maxlength="100" required>
<label for="admin-csr-ou">${t("Organisationseinheit (OU), optional", "Organizational unit (OU), optional")}</label><input id="admin-csr-ou" maxlength="100">
<label for="admin-csr-l">${t("Ort (L), optional", "Locality (L), optional")}</label><input id="admin-csr-l" maxlength="100">
<label for="admin-csr-st">${t("Bundesland (ST), optional", "State (ST), optional")}</label><input id="admin-csr-st" maxlength="100">
<label for="admin-csr-c">${t("Land (C), zwei Großbuchstaben", "Country (C), two uppercase letters")}</label><input id="admin-csr-c" pattern="[A-Z]{2}" maxlength="2" value="DE" required>
<label for="admin-csr-key">${t("RSA-Schlüssellänge", "RSA key size")}</label><select id="admin-csr-key"><option>2048</option><option selected>3072</option><option>4096</option></select>
<label for="admin-csr-months">${t("Gewünschte Gültigkeit in Monaten (CA entscheidet)", "Requested validity in months (determined by CA)")}</label><input id="admin-csr-months" type="number" min="1" max="36" value="12" required>
<p>${t("Der private Schlüssel entsteht nicht exportierbar im Key Vault. Der CSR-Download startet nach erfolgreicher Erstellung automatisch. Falls der Browser ihn blockiert, bei dem ausstehenden Request auf CSR herunterladen klicken.",
  "The private key is created as non-exportable in Key Vault. The CSR download starts automatically after successful creation. If the browser blocks it, click Download CSR on the pending request.")}</p>
<p data-admin-message role="alert"></p>
<button type="submit">${t("Request im Key Vault erstellen", "Create request in Key Vault")}</button><button type="button" data-admin-close>${t("Abbrechen", "Cancel")}</button>
</form></dialog>
<dialog id="admin-merge-dialog" aria-labelledby="admin-merge-title">
<form id="admin-merge-form"><h2 id="admin-merge-title">${t("Signierte Zertifikatsantwort", "Signed certificate response")}</h2>
<label for="admin-merge-name">${t("Ausstehender Request", "Pending request")}</label><input id="admin-merge-name" readonly>
<label for="admin-merge-file">${t("Öffentliches Zertifikat: PEM-Kette oder CER/CRT (DER), kein P7B", "Public certificate: PEM chain or CER/CRT (DER), not P7B")}</label>
<input id="admin-merge-file" type="file" accept=".pem,.cer,.crt" required>
<p>${t("Die Antwort muss Code-Signing-EKU enthalten und zum privaten Schlüssel dieses Requests passen.", "The response must contain the code-signing EKU and match the private key of this request.")}</p>
<p>${t("Keine PFX-Datei: Hier nur die öffentliche CA-Antwort (CER/CRT oder PEM) hochladen. Ein vorhandenes PFX mit eigenem privaten Schlüssel stattdessen unter Vorhandenes PFX importieren mit einem neuen Zertifikatsnamen importieren.",
  "No PFX file: Upload only the public CA response (CER/CRT or PEM) here. Import an existing PFX with its own private key under Import an existing PFX using a new certificate name instead.")}</p>
<p data-admin-message role="alert"></p>
<button type="submit">${t("Importieren und mit Schlüssel verbinden", "Import and associate with key")}</button><button type="button" data-admin-close>${t("Abbrechen", "Cancel")}</button>
</form></dialog>
<dialog id="admin-delete-dialog" aria-labelledby="admin-delete-title">
<form id="admin-delete-form"><h2 id="admin-delete-title">${t("Zertifikat geschützt löschen", "Safely delete certificate")}</h2>
<p>${t("Alle Versionen von", "All versions of")} <strong id="admin-delete-name"></strong> ${t("samt zugeordnetem Schlüssel/Secret werden per Soft Delete entfernt.", "and the associated key/secret will be soft-deleted.")}</p>
<label for="admin-delete-confirm">${t("Zertifikatsnamen exakt wiederholen", "Repeat the exact certificate name")}</label><input id="admin-delete-confirm" autocomplete="off" required>
<p data-admin-message role="alert"></p>
<button type="submit">${t("Soft Delete bestätigen", "Confirm soft delete")}</button><button type="button" data-admin-close>${t("Abbrechen", "Cancel")}</button>
</form></dialog>
</div>
<div id="admin-general-panel" role="tabpanel" aria-labelledby="admin-general-tab">
<section aria-labelledby="admin-workers-title">
<h2 id="admin-workers-title">${t("Worker-Startmodus", "Worker start mode")}</h2>
<p>${t("Gilt gemeinsam für Analyse und Signer. Ein deaktivierter Signer bleibt deaktiviert.",
  "Applies to analysis and signer together. A disabled signer stays disabled.")}</p>
<p id="admin-workers-current" role="status">${t("Nicht bestätigt", "Unconfirmed")}</p>
<form id="admin-workers-form">
<fieldset class="admin-worker-options" aria-label="${t("Startmodus", "Start mode")}">
<div class="admin-worker-scheduled">
<div class="admin-worker-mode">
<label class="admin-checkbox"><input id="admin-workers-schedule" type="radio" name="worker-mode" value="schedule" disabled> ${t("Zeitgesteuert", "Scheduler")}</label>
<button id="admin-workers-schedule-info" class="admin-info" type="button" aria-label="${t("Information zur zeitgesteuerten Ausführung", "About Scheduler")}" aria-haspopup="dialog" aria-controls="admin-workers-schedule-help" disabled>i</button>
</div>
<fieldset id="admin-workers-interval" class="admin-worker-intervals" aria-label="${t("Intervall (Sekunden)", "Interval (seconds)")}">
<label class="admin-checkbox"><input id="admin-workers-interval-60" type="radio" name="worker-interval" value="60" disabled> ${t("60 Sekunden", "60 seconds")}</label>
<label class="admin-checkbox"><input id="admin-workers-interval-120" type="radio" name="worker-interval" value="120" disabled> ${t("120 Sekunden", "120 seconds")}</label>
</fieldset>
</div>
<div class="admin-worker-mode">
<label class="admin-checkbox"><input id="admin-workers-event" type="radio" name="worker-mode" value="event" disabled> ${t("Ereignisgesteuert", "Event-driven")}</label>
<button id="admin-workers-event-info" class="admin-info" type="button" aria-label="${t("Information zur ereignisgesteuerten Ausführung", "About Event-driven")}" aria-haspopup="dialog" aria-controls="admin-workers-event-help" disabled>i</button>
</div>
</fieldset>
<button id="admin-workers-save" type="submit" disabled>${t("Speichern", "Save")}</button>
<button id="admin-workers-reload" type="button" disabled>${t("Status neu laden", "Refresh status")}</button>
</form>
<p id="admin-workers-message" role="status" aria-live="polite"></p>
<dialog id="admin-workers-schedule-help" class="admin-worker-help" aria-labelledby="admin-workers-schedule-help-title">
<h2 id="admin-workers-schedule-help-title">${t("Zeitgesteuert", "Scheduler")}</h2>
<p>${t("Die Worker werden regelmäßig gestartet, auch wenn gerade keine Aufträge warten. Wählen Sie rechts neben der Option ein gemeinsames Intervall von 60 oder 120 Sekunden.",
  "Workers start regularly, even when no work is waiting. Select a shared interval of 60 or 120 seconds beside this option.")}</p>
<p>${t("Azure-Zeitpläne unterstützen nur volle Minuten. Containerstart und laufende Aufträge können die tatsächliche Ausführung verzögern. Regelmäßige Starts können auch im Leerlauf Azure-Kosten verursachen.",
  "Azure schedules support whole minutes only. Container startup and running work can delay executions. Regular starts can incur Azure costs even when idle.")}</p>
<form method="dialog"><button type="submit" data-admin-close>${t("Schließen", "Close")}</button></form>
</dialog>
<dialog id="admin-workers-event-help" class="admin-worker-help" aria-labelledby="admin-workers-event-help-title">
<h2 id="admin-workers-event-help-title">${t("Ereignisgesteuert", "Event-driven")}</h2>
<p>${t("Die Worker starten bei wartenden Aufträgen in den Azure Storage Queues. Leere Queues starten keine Worker. Azure prüft die Queues alle 60 Sekunden; der Start erfolgt daher nicht sofort.",
  "Workers start when work is waiting in the Azure Storage Queues. Empty queues do not start workers. Azure checks the queues every 60 seconds, so startup is not immediate.")}</p>
<p>${t("Die Intervallauswahl gilt nur für den Zeitplan und ist hier deaktiviert. Beim ersten Aktivieren richtet die Anwendung bei Bedarf Outbox, Queues und Datenzugriffsrechte ein; dafür ist die einmalige Azure-Rechtefreigabe erforderlich. Fixe Azure-Kosten bleiben bestehen.",
  "The interval selection applies only to scheduled execution and is disabled here. First activation provisions the outbox, queues and data-access permissions as needed; this requires the one-time Azure permission approval. Fixed Azure costs remain.")}</p>
<form method="dialog"><button type="submit" data-admin-close>${t("Schließen", "Close")}</button></form>
</dialog>
<dialog id="admin-workers-dialog" aria-labelledby="admin-workers-confirm-title">
<h2 id="admin-workers-confirm-title">${t("Worker-Umstellung bestätigen", "Confirm worker reconfiguration")}</h2>
<p>${t("Speichern pausiert neue Schreibzugriffe und Worker-Starts, wartet auf laufende Arbeit und richtet bei Bedarf die private Outbox, Queues und festgelegten Datenzugriffsrechte ein. Dies kann Azure-Kosten verursachen. Images, Scanner-Versionen und Signaturberechtigungen bleiben unverändert. Neue Worker-Ausführungen verwenden anschließend die gespeicherten Einstellungen; ein Web-App-Neustart ist nicht erforderlich. Der Vorgang läuft nach dem Schließen der Seite weiter.",
  "Saving pauses new writes and worker starts, waits for running work, and provisions the private outbox, queues and fixed data-access grants when needed. Azure charges can apply. Images, scanner versions and signing permissions remain unchanged. New worker executions then use the saved settings; no web app restart is required. The operation continues after closing this page.")}</p>
<button id="admin-workers-confirm" type="button">${t("Speichern und anwenden", "Save and apply")}</button>
<button id="admin-workers-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
</dialog>
</section>
<section aria-labelledby="admin-email-title">
<h2 id="admin-email-title">E-Mail</h2>
<p>${t("Nach bestätigter Signierung oder Ablehnung erhält der Check-in-Benutzer eine englische E-Mail mit Dateiname, Check-in-Zeitpunkt, Approver und Bemerkung. Bei Erfolg ist ein geschützter Downloadlink enthalten; automatische Freigaben sind gekennzeichnet. E-Mail-Fehler verändern den Signaturstatus nicht.",
  "After confirmed signing or rejection, the check-in user receives an English email with filename, check-in timestamp, approver and comment. Success includes a protected download link; automatic approval is identified. Email failures do not change the signing state.")}</p>
<p id="admin-email-status" role="status" aria-live="polite">${t("Nicht bestätigt", "Unconfirmed")}</p>
<form id="admin-email-form">
<label for="admin-email-approver">${t("Genehmiger-E-Mail-Adresse", "Approver email address")}</label>
<input id="admin-email-approver" type="email" maxlength="254" autocomplete="off" placeholder="approvers@example.com" disabled>
<p>${t("Einmal je wartendem Check-in, auch für bei Aktivierung bereits wartende Approvals; keine Erinnerungen. Leer lassen deaktiviert nur diese Genehmiger-Benachrichtigungen. Neue Ergebnis-E-Mails werden nur für zukünftig abgeschlossene Vorgänge versendet. Unklarer Versand wird nicht blind wiederholt.",
  "One notification per waiting check-in, including requests already pending when enabled; no reminders. Leave blank to disable approver notifications only. Result emails cover future completed outcomes only. Uncertain sends are not blindly repeated.")}</p>
<p id="admin-email-exchange-sender-row"><span class="admin-email-sender-label">${t("Absender Adresse", "Sender address")}</span><sup><button id="admin-email-sender-info" class="admin-info" type="button" aria-label="${t("Information zur Absender Adresse", "Sender address information")}" aria-haspopup="dialog" aria-controls="admin-email-sender-help" disabled>i</button></sup>: <span id="admin-email-exchange-sender" aria-live="polite">${t("Nicht eingerichtet", "Not configured")}</span></p>
<label id="admin-email-smtp-sender-label" for="admin-email-sender" hidden>${t("Absender Adresse", "Sender address")}</label>
<input id="admin-email-sender" data-admin-smtp type="email" maxlength="254" autocomplete="off" placeholder="codesigning@example.com" hidden disabled>
<button id="admin-email-test" type="button" disabled>${t("Test-E-Mail senden...", "Send test email...")}</button>
<p>${t("Der Test verwendet die aktuellen Eingaben, ohne sie zu speichern oder den regulären Versand zu aktivieren. Die Zieladresse wird im Dialog abgefragt. Versand über die Signer-Identität im nächsten E-Mail-Durchlauf; bis zu 15 Minuten Wartezeit.",
  "The test uses the current entries without saving them or enabling regular notifications. Enter the recipient in the dialog. Dispatch uses the signer identity during its next email phase; allow up to 15 minutes.")}</p>
<label for="admin-email-mode">${t("Versandart", "Delivery provider")}</label>
<select id="admin-email-mode" disabled>
<option value="none">${t("Kein E-Mail-Versand", "No email")}</option>
<option id="admin-email-exchange-option" value="exchange" disabled>Exchange Online</option><option value="smtp">SMTP</option>
</select>
<p id="admin-email-exchange-status" role="status" aria-live="polite">${t("Exchange-Vorbereitung nicht bestätigt.", "Exchange preparation unconfirmed.")}</p>
<p id="admin-email-exchange-hint">${t("Zuerst den Code-Signer installieren, dann scripts\\Setup-Email.ps1 erfolgreich ausführen und die Einstellungen neu laden. Erst danach ist Exchange Online auswählbar. Den Exchange-Absender ausschließlich mit dem Setup-Skript setzen; hier ist nur die Empfängeradresse bearbeitbar. SMTP-Absender bleiben bearbeitbar. Speichern erstellt keine Postfächer und vergibt keine Rechte.",
  "Install the code signer first, then successfully run scripts\\Setup-Email.ps1 and reload settings. Only then can Exchange Online be selected. Set the Exchange sender exclusively with the setup script; only the recipient address is editable here. SMTP senders remain editable. Saving does not create mailboxes or grant permissions.")}</p>
<fieldset id="admin-email-smtp" hidden><legend>${t("SMTP-Einstellungen", "SMTP settings")}</legend>
<label for="admin-email-host">${t("SMTP-Server (DNS-Name oder IP-Adresse, ohne Protokoll)", "SMTP server (DNS name or IP address, no protocol)")}</label>
<input id="admin-email-host" data-admin-smtp maxlength="253" autocomplete="off" required disabled>
<label for="admin-email-port">${t("Port", "Port")}</label>
<input id="admin-email-port" data-admin-smtp type="number" min="1" max="65535" step="1" value="587" required disabled>
<label class="admin-checkbox" for="admin-email-tls"><input id="admin-email-tls" data-admin-smtp type="checkbox" checked disabled> ${t("TLS aktivieren (verpflichtendes STARTTLS)", "Enable TLS (mandatory STARTTLS)")}</label>
<p>${t("STARTTLS, üblicherweise Port 587 oder 25; kein implizites TLS auf Port 465. Zertifikate werden immer geprüft. Passwortanmeldung ist nur mit TLS erlaubt.",
  "STARTTLS, usually port 587 or 25; no implicit TLS on port 465. Certificates are always verified. Password authentication requires TLS.")}</p>
<p id="admin-email-cleartext-warning" role="note" hidden>${t("Achtung: Ohne TLS werden E-Mail-Inhalte und Adressen unverschlüsselt an den SMTP-Server übertragen. Nur für ein bewusst eingerichtetes internes Relay verwenden.",
  "Warning: without TLS, email content and addresses are transmitted unencrypted to the SMTP server. Use only with a deliberately configured internal relay.")}</p>
<label class="admin-checkbox" for="admin-email-auth"><input id="admin-email-auth" data-admin-smtp type="checkbox" disabled> ${t("SMTP-Anmeldung mit Benutzername und Passwort", "SMTP username/password authentication")}</label>
<label for="admin-email-username">${t("Benutzername", "Username")}</label>
<input id="admin-email-username" maxlength="256" autocomplete="off" required disabled>
<label for="admin-email-password">${t("Passwort", "Password")}</label>
<input id="admin-email-password" type="password" maxlength="1024" autocomplete="new-password" disabled>
<p>${t("Passwörter werden versioniert in einem separat berechtigten Key-Vault-Secret gespeichert und nie zurückgegeben. Leer lassen behält das gespeicherte Passwort nur bei unverändertem Server, Port und Benutzernamen. Nach Änderungen erneut eingeben. Ein ungespeicherter Test legt bei Bedarf nur eine Secret-Version an.",
  "Passwords are versioned in a separately authorized Key Vault secret and are never returned. Leave blank to retain the saved password only when server, port and username are unchanged; otherwise enter it again. An unsaved test may create a secret version only.")}</p>
</fieldset>
<button id="admin-email-save" type="submit" disabled>${t("E-Mail-Einstellungen speichern", "Save email settings")}</button>
</form>
<button id="admin-email-reload" type="button">${t("Einstellungen neu laden", "Reload settings")}</button>
<p id="admin-email-message" role="alert"></p>
<button id="admin-email-test-status-reload" type="button" hidden>${t("Teststatus prüfen", "Check test status")}</button>
<p id="admin-email-test-result" role="status" aria-live="polite"></p>
<dialog id="admin-email-sender-help" aria-labelledby="admin-email-sender-help-title">
<h2 id="admin-email-sender-help-title">${t("Absender Adresse", "Sender address")}</h2>
<p>${t("Die Mail Adresse kann durch das E-Mail Setup geändert werden", "The email address can be changed through email setup.")}</p>
<button type="button" data-admin-close>${t("Schließen", "Close")}</button>
</dialog>
<dialog id="admin-email-test-dialog" aria-labelledby="admin-email-test-title">
<form id="admin-email-test-form"><h2 id="admin-email-test-title">${t("Test-E-Mail senden", "Send test email")}</h2>
<label for="admin-email-test-recipient">${t("Zieladresse", "Recipient address")}</label>
<input id="admin-email-test-recipient" type="email" maxlength="254" autocomplete="off" required>
<p>${t("Es wird eine echte E-Mail mit den aktuellen, noch nicht gespeicherten Eingaben angefordert. Transportannahme ist keine Zustellbestätigung.",
  "This requests a real email using the current, unsaved entries. Transport acceptance is not proof of delivery.")}</p>
<p id="admin-email-test-message" data-admin-message role="alert"></p>
<button id="admin-email-test-send" type="submit">${t("Testversand anfordern", "Request test email")}</button>
<button id="admin-email-test-cancel" type="button">${t("Abbrechen", "Cancel")}</button>
</form></dialog>
</section>
<section aria-labelledby="admin-retention-title">
<h2 id="admin-retention-title">${t("Auditdaten: WORM-Aufbewahrung", "Audit data: WORM retention")}</h2>
<p id="admin-retention-status" role="status" aria-live="polite">${t("Nicht bestätigt", "Unconfirmed")}</p>
<p>${t("Die Azure-Richtlinie gilt ausschließlich für den Audit-Container. Nach dem Sperren kann sie nicht entfernt oder verkürzt werden. Der Löschschutz gilt pro Datensatz für die gewählte Dauer ab Erstellung, auch bei bereits vorhandenen Daten. Nach Fristablauf ist Löschen wieder möglich; die Richtlinie bleibt gesperrt. Neue Auditdaten bleiben schreibbar. Keine automatische Löschung.",
  "The Azure policy applies only to the audit container. Once locked, it cannot be removed or shortened. Each record is protected from deletion for the selected duration from creation, including existing records. Deletion becomes possible after expiry; the policy remains locked. New audit records can still be written. No automatic deletion.")}</p>
<form id="admin-retention-form">
<label for="admin-retention-days">${t("Aufbewahrung in Tagen (1 bis 146000, keine Vorgabe)", "Retention in days (1 to 146000, no default)")}</label>
<input id="admin-retention-days" type="number" min="1" max="146000" step="1" required disabled>
<label for="admin-retention-confirm">${t("Zum Bestätigen WORM eingeben", "Type WORM to confirm")}</label>
<input id="admin-retention-confirm" maxlength="4" autocomplete="off" required disabled>
<button id="admin-retention-activate" type="submit" disabled>${t("Audit-WORM einmalig aktivieren", "Activate audit WORM once")}</button>
</form>
<button id="admin-retention-reload" type="button">${t("Azure-WORM-Status neu laden", "Reload Azure WORM status")}</button>
<p id="admin-retention-message" role="alert"></p>
</section>
<section><h2>${t("Kostenanalyse", "Cost analysis")}</h2>
<p>${t("Die Kostenanalyse der Resource Group wird im Azure-Portal mit den Berechtigungen des angemeldeten Benutzers geöffnet. Es werden keine zusätzlichen Kostenleserechte an die Anwendung vergeben.",
  "Open the resource group's cost analysis in the Azure portal using your own permissions. No additional cost-reading permissions are granted to the application.")}</p>
<a id="admin-cost-link" target="_blank" rel="noopener noreferrer" hidden>${t("Kostenanalyse im Azure-Portal öffnen", "Open cost analysis in Azure portal")}</a>
<p id="admin-general-message" role="status"></p>
</section>
</div>
</section>`;
}

export const administrationPage = renderAdministrationPage();
