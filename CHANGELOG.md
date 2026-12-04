# Changelog

Alle nennenswerten Änderungen an diesem Projekt werden in dieser Datei dokumentiert. Das Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/de/1.1.0/). Die npm-Paketversion folgt [Semantic Versioning](https://semver.org/lang/de/); die angezeigte Anwendungsversion hat das Format `<major>.<minor>.<YYYYMMDD><Zähler>` (siehe [DEVELOPER.md](DEVELOPER.md#versionierung)).

## [Unreleased]

## [1.0.0] – 2026-11-10

Erste stabile Version (Anwendungsversion `1.0.2026111003`). Sie fasst den bisherigen Pilotstand (Versionen `0.1.x`) zusammen.

### Hinzugefügt

- **Check-in** für einzelne UTF-8-Dateien (`.ps1`, `.py`, `.java`, `.js`, bis 1.000.000 Bytes) mit Beschreibung und Abteilung, dauerhafter Speicherung in privatem Azure Blob Storage und Audit-GUID je Einreichung.
- **Statusansicht** für Requestoren mit Check-in-Auswahl, horizontalem Prozessstatus, Sicherheitsbewertung und eingeklapptem Audit-Trail; der Status aktualisiert sich automatisch.
- **Asynchrone Analyse** in einem isolierten Container-Apps-Job: PSScriptAnalyzer 1.25.0 (PowerShell), Semgrep 1.184.0 mit kuratierten Sicherheitsregeln (Python, Java, JavaScript), Gitleaks 8.30.1 (Secrets) und eine KI-Sicherheitsbewertung über Azure AI Foundry (Promptversion `scanner-review-v5`, ein Korrekturversuch).
- **Sicherheitsbewertung** nach Richtlinie `security-rating-v2` mit vier Risikostufen; automatische Freigabe ausschließlich bei „Kein Sicherheitsrisiko erkannt“.
- **Drei fachliche Rollen:** Code-Signing Requestor (Einreichen), Approver (nur ausstehende Freigaben entscheiden) und Auditor (alle Check-ins und Freigaben lesen). Alle drei Gruppenlisten sind in der Administration verwaltbar; bestehende Installationen übernehmen die bisherige Approver-Gruppe.
- **Approver-Seite** mit Auswahlliste der ausstehenden Freigaben, kompakter Ergebnisübersicht (KI-Zusammenfassung, Approval-Status, Approver, Bemerkung), einklappbaren Scanner-Details und Prüfverlauf.
- **Zeitstempel (RFC 3161):** optionaler Zeitstempelserver in der Administration (Formatprüfung und Test-Zeitstempel beim Speichern). Die URL wird beim Check-in gebunden; PowerShell erhält eine Authenticode-Gegensignatur, Python/Java/JavaScript ein Zeitstempel-Token in der `.sig.json`. Schlägt der Zeitstempel fehl, wird ohne Zeitstempel signiert, die Datei bleibt verfügbar und eine Warnung erscheint auf Check-in-, Approver- und Auditor-Seite sowie im Audit.
- **Signaturzertifikat je Code-Signing-Requestor-Gruppe:** Zuordnung in der Administration; das Zertifikat wird beim Check-in an die Einreichung gebunden und vom Signaturdienst verwendet. Ohne Zuordnung gilt das gültige Zertifikat mit der längsten Laufzeit. Ein abgelaufenes zugeordnetes Zertifikat bricht Check-in und Approval mit Fehlermeldung ab; mehrdeutige Zuordnungen lehnen den Check-in ab. Zertifikatsfehler des Signaturdienstes werden einmalig auditiert und nicht minütlich wiederholt.
- **Freigabe trotz abgebrochener Analyse:** manuelles Approval nach ausdrücklich bestätigtem Warndialog; die Bestätigung wird in der auditierten Entscheidung gespeichert.
- **Signierdienst** als separater Job mit nicht exportierbaren Key-Vault-Schlüsseln: Authenticode (OpenAuthenticode 0.6.3) für PowerShell, separate RS256-Signaturdatei (`<Datei>.sig.json`) für Python, Java und JavaScript sowie das Prüfskript `scripts/verify-detached.mjs`.
- **Kryptoagilität:** zentrale Algorithmen-Registry (`src/signing/algorithms.ts`) für Schlüsseltypen, Key-Vault-Signatur, Verifikation und Authenticode-Hash als Vorbereitung auf Post-Quanten-Signaturen (ML-DSA). Das Prüfskript erkennt den Algorithmus aus der Signaturdatei und meldet unbekannte Algorithmen ausdrücklich.
- **Auditor-Seite** mit Auswahlliste aller Check-ins, Dateisuche (Dateiname oder Audit-GUID) und gut lesbarem Audit-Trail: Schritte in Prozessreihenfolge, in einklappbaren Phasen mit Zusammenfassung, mit sekundengenauer Zeit, Zeit seit Check-in-Beginn, ausführender Person bzw. Systemdienst und Ergebnis; darunter die Ergebnisse im Detail (schreibgeschützt).
- **Administration** für Azure-Owner/-Contributor der Resource Group: Entra-Gruppen je Rolle (Code-Signing Requestor, Approver, Auditor) als Auswahlliste mit sofortigem, auditiertem Speichern sowie Verwaltung von Code-Signing-Zertifikaten (PFX-Import, CSR im Key Vault, Import der CA-Antwort).
- **Entra-Anmeldung** über App Service Authentication mit Managed-Identity-Federation, Gruppenprüfung über Microsoft Graph und optionaler kennwortloser Anmeldung.
- **Installationsskript** `scripts/Install-Azure.ps1` und neues **Update-Skript** `scripts/Update-Azure.ps1` (Signer → Web → Analyse, Prüfung und automatisches Rollback).
- **Installationspaket** `installationpackage/`: wird vom Commit-Hook nach erfolgreichen Tests (bzw. mit `npm run package`) aus dem gebauten Stand erzeugt; Installation und Live-Update laufen aus diesem Verzeichnis. Install- und Update-Skript prüfen Manifest-Hashes und Version gegen den Quellcode und führen die Tests im Quellcode aus.
- Dokumentation: überarbeitete `README.md` mit Screenshots des Check-in- und Approval-Prozesses, neue `DEVELOPER.md` und dieser Changelog.

### Geändert

- Anwendungsversion auf Major/Minor `1.0` und npm-Paketversion auf `1.0.0` angehoben.
- Standardwerte für Neuinstallationen: Resource Group `RG-Codesigning`, Region Deutschland (`germanywestcentral`) und Modell-SKU `DataZoneStandard` (Verarbeitung in der EU-Datenzone). Bestehende Modelldeployments behalten ihre SKU; `Update-Azure.ps1` verwendet ebenfalls `RG-Codesigning` als Default. Beispielmodell in der Dokumentation ist `gpt-4.1` `2025-04-14`, da `gpt-4o` für neue Deployments abgekündigt ist.

### Behoben

- `Install-Azure.ps1` brach unter Windows bei Microsoft-Graph-Abfragen ab, weil `az.cmd` das `&` in Query-Strings als Befehlstrenner interpretierte. Query-Parameter werden jetzt als JSON-Datei über `--url-parameters` übergeben.

### Bekannte Einschränkungen

- Audit-Daten sind dauerhaft, ohne gesperrte WORM-Richtlinie aber nicht revisionssicher.
- Keine Sperrstatusprüfung (CRL/OCSP) der Signaturen; die Vertrauenskette der Zeitstempelstelle wird vom Prüfskript für separate Signaturen nicht geprüft.
- Signaturen verwenden RSA und sind nicht quantensicher; ML-DSA ist erst nach Verfügbarkeit in Azure Key Vault (und für PowerShell in Windows Authenticode) möglich.
- Die Analyse ist statisch; sie ersetzt keine menschliche Prüfung und keinen Penetrationstest.

[Unreleased]: https://github.com/Kili69/automated-codesigning/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Kili69/automated-codesigning/releases/tag/v1.0.0
