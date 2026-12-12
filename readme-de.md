# Automated Code Signature

[English](README.md) | [**Deutsch**](readme-de.md)

Die Dokumentationsbilder verwenden anonymisierte Beispielidentitäten und Audit-Referenzen.

<p align="center"><img src="./public/yeti-logo.png" alt="Automated Code Signature Logo" width="180"></p>
<p align="center"><strong>Sichere, nachvollziehbare und delegierte Code-Signierung in Azure – mit KI-gestützter Sicherheitsbewertung</strong></p>
<p align="center"><a href="#12-update"><img src="https://img.shields.io/badge/version-1.0.0-0A66C2" alt="Version 1.0.0"></a> <img src="https://img.shields.io/badge/platform-Azure%20App%20Service-0078D4?logo=microsoftazure" alt="Azure App Service"> <img src="https://img.shields.io/badge/Azure%20AI-Foundry-0078D4?logo=microsoftazure" alt="Azure AI Foundry"> <img src="https://img.shields.io/badge/Node.js-24%20LTS-5FA04E?logo=nodedotjs&logoColor=white" alt="Node.js 24 LTS"> <img src="https://img.shields.io/badge/PowerShell-7.4%2B-5391FE?logo=powershell&logoColor=white" alt="PowerShell 7.4 oder neuer"></p>
<p align="center">PowerShell · Python · Java · JavaScript</p>

---

<p align="center"><a href="https://buymeacoffee.com/andreaslmuz"><img src="https://img.shields.io/badge/%E2%98%95-Buy_me_a_coffee-FFDD00?style=for-the-badge&logoColor=000000" alt="Buy me a coffee"></a></p>

<br>

## In diesem Artikel

<p align="center"><a href="#1-warum-code-signierung-wichtig-ist">Warum Code-Signierung</a> &bull; <a href="#3-arbeiten-mit-der-anwendung">So arbeiten Sie damit</a> &bull; <a href="#4-so-funktioniert-es">Funktionsweise</a> &bull; <a href="#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist">Automatisch oder Approval</a> &bull; <a href="#7-voraussetzungen">Voraussetzungen</a> &bull; <a href="#8-installation-per-skript">Installation</a> &bull; <a href="#10-konfiguration-nach-der-installation">Konfiguration</a> &bull; <a href="#12-update">Update</a> &bull; <a href="#13-troubleshooting">Troubleshooting</a></p>

<details>
<summary><b>Alle Abschnitte</b></summary>

1. [Warum Code-Signierung wichtig ist](#1-warum-code-signierung-wichtig-ist)
2. [Was die Lösung leistet](#2-was-die-lösung-leistet)
3. [Arbeiten mit der Anwendung](#3-arbeiten-mit-der-anwendung)
4. [So funktioniert es](#4-so-funktioniert-es)
5. [Wann automatisch signiert wird – und wann ein Approval nötig ist](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist)
6. [Rollen](#6-rollen)
7. [Voraussetzungen](#7-voraussetzungen)
8. [Installation per Skript](#8-installation-per-skript)
9. [Installation per Pipeline](#9-installation-per-pipeline)
10. [Konfiguration nach der Installation](#10-konfiguration-nach-der-installation)
11. [Signaturen prüfen](#11-signaturen-prüfen)
12. [Update](#12-update)
13. [Troubleshooting](#13-troubleshooting)
14. [Sicherheit und Grenzen](#14-sicherheit-und-grenzen)
15. [Weiterführende Dokumentation](#15-weiterführende-dokumentation)

</details>

## Überblick

Automated Code Signature ist eine Webanwendung, über die Entwicklerinnen und Entwickler Skripte und Quellcode **signieren lassen, ohne selbst Zugriff auf den privaten Schlüssel zu haben**. Jede eingereichte Datei wird vor der Signierung statisch analysiert und von einer KI bewertet. Abhängig vom erkannten Risiko wird sie **automatisch signiert** oder einem **Approver zur Freigabe** vorgelegt. Jeder Schritt wird lückenlos protokolliert.

## 1. Warum Code-Signierung wichtig ist

Eine digitale Signatur beantwortet zwei Fragen:

- **Woher stammt die Datei?** Die Signatur weist nach, wer die Datei freigegeben hat.
- **Wurde sie seitdem verändert?** Schon eine geänderte Zeile macht die Signatur ungültig.

Damit ist die Signatur die Grundlage dafür, dass Systeme – etwa über die PowerShell-Ausführungsrichtlinie `AllSigned` oder über App Control – nur vertrauenswürdigen Code ausführen.

> [!IMPORTANT]
> **Code-Signierung ist keine Qualitätssicherung.** Eine gültige Signatur garantiert weder sicheren noch fehlerfreien Code, und sie garantiert nicht, dass jede Umgebung die Ausführung erlaubt.

Das eigentliche Risiko liegt beim **privaten Schlüssel**: Wer ihn verwenden kann, kann beliebigen Code im Namen des Unternehmens signieren. Liegen Code-Signing-Zertifikate als PFX-Datei auf Entwicklerrechnern oder Build-Servern, ist dieser Schutz kaum zu gewährleisten – und es ist nicht nachvollziehbar, wer wann was signiert hat.

## 2. Was die Lösung leistet

| Herausforderung | Lösung |
| --- | --- |
| Private Schlüssel dürfen nicht in Entwicklerhände | Schlüssel liegen **nicht exportierbar im Azure Key Vault**. Signiert wird ausschließlich in einem separaten, geschützten Signaturdienst (Azure Container Apps Job). |
| Es soll nicht „blind“ signiert werden | Jede Datei wird vorher von **statischen Scannern** und einer **KI-Analyse (Azure AI Foundry)** geprüft – ohne den Code auszuführen. |
| Nicht jede Signierung braucht einen Menschen | Ein konfigurierbarer **Freigabe-Slider** legt fest, bis zu welcher Risikostufe automatisch signiert wird. |
| Verantwortlichkeiten müssen klar sein | Anmeldung über **Microsoft Entra ID**; Rollen über Entra-Sicherheitsgruppen. Jede Einreichung und Freigabe ist einer Person zugeordnet. |
| Signaturen sollen langfristig prüfbar sein | Optionaler **RFC-3161-Zeitstempel**: Die Signatur bleibt auch nach Ablauf des Zertifikats überprüfbar. |
| Nachweis gegenüber Revision und Audit | Vollständiger **Audit-Trail** je Einreichung (Audit-GUID, SHA-256), optional in **WORM-Speicher** gegen Änderung und Löschung geschützt. |

### Was die Risikobewertung leisten kann – und was nicht

Die Risikobewertung beruht **ausschließlich auf statischer Analyse**: Scanner und KI lesen den Quelltext, **führen ihn aber nie aus**. Was der Code zur Laufzeit tatsächlich tut, bleibt deshalb unbewertet – etwa nachgeladene Inhalte, Verhalten abhängig von Umgebung oder Eingaben oder geschickt verschleierte Logik.

Die Bewertung ist damit ein **Hinweis, keine Prüfung mit Sicherheitsgarantie**. Sie vermittelt dem Approver einen **ersten Eindruck** und lenkt seinen Blick auf auffällige Stellen. Die Entscheidung, ob eine Datei signiert werden darf, ersetzt sie nicht:

- **„Kein Sicherheitsrisiko erkannt“ heißt nicht „sicher“** – nur, dass die statische Analyse keine konkreten Hinweise gefunden hat.
- KI-Bewertungen können Befunde übersehen oder falsch einordnen.
- Die Verantwortung für den Code bleibt beim **Einreicher** und bei einer manuellen Freigabe auch beim **Approver**.

> [!IMPORTANT]
> Je weiter der Freigabe-Slider in Richtung automatische Signierung steht, desto mehr verlassen Sie sich allein auf diese statische Einschätzung. Für sensible Umgebungen empfiehlt sich deshalb eine strenge Einstellung ([Abschnitt 5](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist)) und ein ergänzender Code-Review im eigenen Entwicklungsprozess.

## 3. Arbeiten mit der Anwendung

Die Anwendung ist unter `https://<App-Name>.azurewebsites.net/` erreichbar. Nach der Entra-Anmeldung zeigt die Navigation alle Seiten, für die Ihre Gruppen berechtigt sind.

So sieht der Alltag für die drei Fachrollen aus: **Requestor** reichen Dateien ein, **Approver** geben frei, **Auditoren** prüfen nach. Welche Rolle was darf, steht in [Abschnitt 6](#6-rollen); was technisch im Hintergrund passiert, in [Abschnitt 4](#4-so-funktioniert-es).

### Datei einreichen (Requestor)

1. **Check-in** öffnen, Datei auswählen, **Beschreibung** (max. 4.000 Zeichen) und **Abteilung** (max. 120 Zeichen) eintragen, **Upload** wählen.
2. Der Tab **Status und Sicherheitsbewertung** zeigt die Audit-GUID und den Fortschritt (Upload → Statische Codeanalyse → KI-Analyse → Sicherheitsbewertung → Approval → Signierung), aktualisiert alle 10 Sekunden.
3. Nach Abschluss erscheinen Risikostufe, Codebeschreibung und Begründung. **Download** liefert das signierte PowerShell-Skript; bei Python, Java und JavaScript gibt es **Signatur herunterladen** und **Originaldatei herunterladen**.

| 1. Datei und Angaben erfassen | 2. Status während der Analyse | 3. Signiert, Download aktiv |
| :---: | :---: | :---: |
| [![Check-in: Datei erfassen](docs/images/checkin-upload.png)](docs/images/checkin-upload.png) | [![Check-in: Status während der Analyse](docs/images/checkin-status-running.png)](docs/images/checkin-status-running.png) | [![Check-in: abgeschlossene Signierung](docs/images/checkin-status-done.png)](docs/images/checkin-status-done.png) |

> [!WARNING]
> Bei Fehler oder Timeout **nicht einfach erneut hochladen** – jeder Upload erzeugt eine neue Einreichung. Prüfen Sie zuerst den Status der angezeigten Audit-GUID.

### Freigeben (Approver)

1. **Approver** öffnen. **Ausstehende Freigaben** listet nur Check-ins, die auf eine Entscheidung warten (Datum, Dateiname, Status, Audit-GUID).
2. Check-in auswählen. **Analyseergebnisse** zeigen Datei, Einreicher, SHA-256, Risikostufe, KI-Zusammenfassung und Status. Die Berichte von PSScriptAnalyzer/Semgrep, Gitleaks und KI lassen sich aufklappen; darunter folgt der Prüf- und Freigabeverlauf.
3. **Begründung** eintragen und **Approval und Signierung beauftragen** oder **Deny** wählen. Der entschiedene Check-in verschwindet aus der Liste; Ergebnisse und Audit-Trail bleiben sichtbar.

| Offene Freigabe (mittleres Risiko) | Aufgeklappte KI-Bewertung |
| :---: | :---: |
| [![Offene Freigabe mit Begründung](docs/images/approval-pending.png)](docs/images/approval-pending.png) | [![Aufgeklappte KI-Sicherheitsbewertung](docs/images/approval-details.png)](docs/images/approval-details.png) |
| **Manuell freigegeben** | **Automatisch freigegeben** |
| [![Manuell freigegebener Check-in](docs/images/approval-approved.png)](docs/images/approval-approved.png) | [![Automatische Freigabe](docs/images/approval-auto.png)](docs/images/approval-auto.png) |

Automatisch freigegebene Vorgänge sind mit „automatische Approval erfolgt“ gekennzeichnet. Wann automatisch freigegeben wird, regelt der Freigabe-Slider – siehe [Abschnitt 5](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist).

### Prüfen (Auditor)

- **Auditor** → **Alle Check-ins und Freigaben** listet alle Vorgänge. **Datei suchen** findet nach Dateiname (auch Teilen, ohne Groß-/Kleinschreibung) oder Audit-GUID.
- Nach der Auswahl erscheint der **Audit-Trail**, gruppiert nach Check-in, Analyse, Freigabe, Signierung und Download – jeder Schritt sekundengenau mit ausführender Person bzw. Systemdienst und Ergebnis (z. B. Scanner-Version, Befunde, Risikostufe, Entscheidung mit Begründung, Zertifikat, Hash der signierten Datei).
- Darunter folgen die Ergebnisse im Detail und die technischen Audit-Daten (JSON). Die Seite ist schreibgeschützt.

### Verwalten (Administration)

Benutzer mit aktiver Azure-Rolle **Owner** oder **Contributor** auf der Resource Group sehen **Administration**. Sie verleiht keine Upload-, Approval- oder Audit-Rechte.

| Tab | Aufgabe | Details |
| --- | --- | --- |
| Allgemein | E-Mail, WORM-Aufbewahrung, Kostenanalyse | [10.6](#106-e-mail-benachrichtigungen), [10.7](#107-audit-daten-per-worm-schützen) |
| Zertifikate | Zertifikate, CSR, Zeitstempel | [10.2](#102-code-signing-zertifikat-bereitstellen), [10.5](#105-zeitstempelserver-einrichten) |
| Gruppen | Rollengruppen und Zertifikatszuordnung | [10.3](#103-rollengruppen-zuordnen) |
| Analyse | KI-Modell, Freigabe-Slider, Scanner-Updates | [10.1](#101-ki-modell-und-kapazität), [10.4](#104-freigaberegel-festlegen), [10.9](#109-scanner-aktuell-halten) |
| Betriebsprotokoll | Technische Ereignisse filtern | [10.10](#1010-betriebsprotokoll-einrichten-optional) |

## 4. So funktioniert es

### Ablauf im Überblick

```mermaid
flowchart LR
  A[1 · Check-in<br/>Datei hochladen] --> B[2 · Statische Analyse<br/>PSScriptAnalyzer / Semgrep]
  B --> C[Secret-Scan<br/>Gitleaks]
  C --> D[KI-Bewertung<br/>Azure AI Foundry]
  D --> E{3 · Risikostufe<br/>vs. Freigabe-Slider}
  E -->|innerhalb der Grenze| F[Automatische Freigabe]
  E -->|über der Grenze| G[Approver:<br/>Approval oder Deny]
  F --> H[4 · Signierung<br/>Key Vault]
  G -->|Approval| H
  G -->|Deny| X[Keine Signierung]
  H --> I[5 · Download<br/>durch Einreicher]
```

1. **Check-in** – Ein angemeldeter Requestor lädt eine Datei mit Beschreibung und Abteilung hoch. Originaldatei, ein Manifest mit SHA-256-Hash und ein Audit-Ereignis werden in privatem Azure Blob Storage gespeichert. Die Einreichung erhält eine eindeutige **Audit-GUID**.
2. **Analyse** – Ein isolierter Hintergrundjob prüft die Datei, **ohne sie auszuführen**:
   - **Statische Analyse:** PSScriptAnalyzer für PowerShell, Semgrep mit kuratierten Sicherheitsregeln für Python, Java und JavaScript.
   - **Secret-Scan:** Gitleaks sucht nach Zugangsdaten. Gefundene Secret-Werte werden nie gespeichert.
   - **KI-Bewertung:** Ein Sprachmodell in Azure AI Foundry bewertet Code und Scanner-Ergebnisse, beschreibt den Code und begründet die Einstufung. Die Texte der KI-Berichte (Codebeschreibung, Begründung, Empfehlungen) sind **immer auf Englisch** – unabhängig von der DE/EN-Oberfläche und der Sprache im Code. Codeausschnitte werden nie übersetzt; ältere, bereits auditierte Berichte bleiben unverändert.
3. **Sicherheitsbewertung und Freigabe** – Aus Scannern und KI entsteht eine Risikostufe. Ob automatisch signiert wird oder ein Approver entscheiden muss, regelt der Freigabe-Slider (siehe [Abschnitt 5](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist)).
4. **Signierung** – Der Signaturdienst signiert mit dem Zertifikat, das beim Check-in über die Requestor-Gruppe festgelegt wurde. Ohne Gruppenzuordnung wird das gültige Code-Signing-Zertifikat mit dem spätesten Ablaufdatum verwendet. **Der private Schlüssel verlässt den Key Vault nie.**
5. **Download** – Nur der ursprüngliche Einreicher kann die signierte Datei herunterladen.

### Unterstützte Dateien

| Dateityp | Statische Analyse | Signaturformat | Download |
| --- | --- | --- | --- |
| PowerShell (`.ps1`) | PSScriptAnalyzer 1.25.0 | Authenticode, eingebettet | `<Name>.signed.ps1` |
| PowerShell-Skriptmodul (`.psm1`) | PSScriptAnalyzer 1.25.0 | Authenticode, eingebettet | `<Name>.signed.psm1` |
| PowerShell-Modulmanifest/Datendatei (`.psd1`) | PSScriptAnalyzer 1.25.0 | Authenticode, eingebettet | `<Name>.signed.psd1` |
| Python (`.py`) | Semgrep 1.184.0 | separate RS256-Signatur | Originaldatei + `<Name>.sig.json` |
| Java (`.java`) | Semgrep 1.184.0 | separate RS256-Signatur | Originaldatei + `<Name>.sig.json` |
| JavaScript (`.js`) | Semgrep 1.184.0 | separate RS256-Signatur | Originaldatei + `<Name>.sig.json` |

**Grenzen für den Check-in:** gültiges UTF-8, höchstens **1 MiB** (1.048.576 Bytes), einfacher ASCII-Dateiname mit maximal 204 Zeichen.

**PowerShell-Module:** Jede `.psm1`- und `.psd1`-Datei einzeln einreichen; Modulordner und ZIP-Pakete werden nicht unterstützt. Statische Analyse, Secret-Scan und KI-Bewertung erfassen nur die eingereichte Datei, einschließlich Import-Code und Manifestverweisen, nicht den Inhalt referenzierter Module, Skripte oder Assemblies. Eingereichte Module/Manifeste werden bei der Analyse nie importiert oder ausgeführt. Verweise wie `RootModule` werden nicht umgeschrieben. Beim Zusammenstellen des Moduls die heruntergeladenen signierten Dateien wieder auf ihre ursprünglichen Dateinamen umbenennen, damit diese Verweise aufgelöst werden; reines Umbenennen verändert den signierten Inhalt nicht.

<details>
<summary><b>Wie werden große Skripte analysiert?</b></summary>

- Die KI prüft große Skripte vollständig in überlappenden Abschnitten (standardmäßig bis zu 24.000 Zeichen pro Aufruf). Alle Abschnittsergebnisse werden ohne Kürzung zusammengeführt; die höchste Risikostufe bleibt erhalten.
- Zeilenangaben beziehen sich auf die Originaldatei; Secrets werden vor der Aufteilung entfernt. Der Audit-Bericht enthält die vollständige Abschnittsabdeckung.
- Weil abschnittsübergreifende Zusammenhänge nicht vollständig im Modellkontext liegen, erhalten mehrteilige Analysen **mindestens „Geringes Sicherheitsrisiko erkannt“** – auch ohne konkrete Befunde.
- Schlägt die KI-Analyse eines großen Skripts fehl oder bleibt sie unvollständig, ist **keine Freigabe und keine Signierung möglich**.
- Große Skripte brauchen mehr Zeit und KI-Kontingent.
- Der historische synchrone KI-Pilot (`POST /api/submissions`, nicht der Signatur-Check-in) bleibt auf 24.000 Zeichen begrenzt.

</details>

### Architektur in Azure

```mermaid
flowchart TB
  U[Benutzer<br/>Browser] -->|Entra ID Anmeldung| W[Web-App<br/>App Service B1]
  subgraph RG[Resource Group · Standard: RG-Codesigning]
    W --> S[(Storage-Konto<br/>Blobs und Queues · privat)]
    W --> AI[Azure AI Foundry<br/>Deployment code-review]
    S --> J1[Analyse-Job<br/>job-pssa-*]
    J1 --> AI
    S --> J2[Signatur-Job<br/>job-signing-*]
    J2 --> KV[Key Vault<br/>privat · Schlüssel nicht exportierbar]
    CR[Container Registry] -.-> J1
    CR -.-> J2
  end
  J2 -.->|optional| TS[RFC-3161-<br/>Zeitstempelserver]
```

| Komponente | Azure-Ressource |
| --- | --- |
| Webanwendung | Linux App Service B1 mit App Service Authentication und Managed Identity |
| Speicher | Storage-Konto (nur privat erreichbar) mit Blob-Containern und Queues |
| KI | Azure AI Foundry (AIServices S0), Modelldeployment `code-review` |
| Analyse | Container Registry, Container-Apps-Umgebung und Job `job-pssa-*` |
| Signierung | Key Vault Standard (privat), Job `job-signing-*` mit eigener Identität |
| Netzwerk | VNet mit Private Endpoints und privaten DNS-Zonen |
| Betriebsprotokoll *(optional)* | Log-Analytics-Workspace, siehe [10.10](#1010-betriebsprotokoll-einrichten-optional) |

Analyse- und Signatur-Job laufen standardmäßig **jede Minute per Zeitplan**. Optional lassen sie sich auf ereignisgesteuerte Verarbeitung über Storage Queues umstellen ([10.11](#1011-ereignisgesteuerte-worker-opt-in)).

Alle Ressourcen liegen in einer Resource Group (Standard `RG-Codesigning`, Region `germanywestcentral`). Die Entra-App-Registrierung ist ein tenant-weites Objekt außerhalb der Resource Group. Container Apps legt zusätzlich die verwaltete Resource Group `ME-<Basisname>-<Kennung>` an (bei älteren Installationen `ME-cs-<Suffix>`).

## 5. Wann automatisch signiert wird – und wann ein Approval nötig ist

Die Entscheidung hängt von zwei Dingen ab: der **Risikostufe**, die die Analyse ermittelt, und der **Slider-Stufe**, die ein Administrator festlegt.

### Schritt 1: Die Analyse ermittelt eine Risikostufe

| Risikostufe | Bedeutung |
| --- | --- |
| 🟢 **Kein Sicherheitsrisiko erkannt** | keine konkreten Hinweise (keine Garantie) |
| 🟡 **Geringes Sicherheitsrisiko erkannt** | Verdachtsmoment oder begrenzter abschnittsübergreifender Kontext |
| 🟠 **Mittleres Sicherheitsrisiko erkannt** | nachvollziehbare, deutliche Hinweise |
| 🔴 **Hohes Sicherheitsrisiko erkannt** | konkrete, belegte Fundstelle im Code |

Scanner-Befunde setzen Mindeststufen: Ein gefundenes **Secret führt immer zu „Hoch“**, ein **Semgrep-Error zu mindestens „Mittel“**. Die Einstufung der KI wird nie herabgesetzt.

### Schritt 2: Der Freigabe-Slider entscheidet

Der Slider **Automatische Signierung** (Administration → Analyse → *Freigabe vor der Signierung*) hat fünf Stufen, von Grün (streng) bis Rot (kein risikobedingtes Approval):

| Slider-Stufe | Automatisch signiert (nach vollständig erfolgreicher Analyse) | Approver erforderlich |
| --- | --- | --- |
| **Manuelles Approval** | keine Datei | jede Datei |
| **Geringes Risiko** | 🟢 kein Risiko | 🟡 🟠 🔴 |
| **Mittleres Risiko** | 🟢 🟡 | 🟠 🔴 |
| **Hohes Risiko** | 🟢 🟡 🟠 | 🔴 |
| **Kein Approval** | 🟢 🟡 🟠 🔴 | nicht aufgrund der Risikostufe |

[![Fünfstufiger Freigabe-Slider in der Administration](docs/images/configuration-approval-en.png)](docs/images/configuration-approval-en.png)

### Regeln, die immer gelten

- **Fehlgeschlagene oder unvollständige Analysen werden nie automatisch freigegeben** – auch nicht bei „Kein Approval“.
- Wurde eine Analyse durch einen **technischen Fehler** abgebrochen, kann ein Approver trotzdem freigeben. Vorher muss er einen Warndialog bestätigen; das wird mit der Entscheidung auditiert. **Ausnahme:** Bei großen Skripten mit fehlgeschlagener KI-Analyse bleibt die Freigabe gesperrt.
- Ein Approver entscheidet mit **Begründung**. Die erste gespeicherte Entscheidung ist endgültig. Eine Ablehnung (**Deny**) führt nie zu einer Signierung.
- Änderungen am Slider gelten sofort, auch für bereits eingereichte, noch nicht entschiedene Dateien. Getroffene Entscheidungen und vorhandene Signaturen bleiben unverändert. Jede Änderung wird revisionsgesichert gespeichert und auditiert.
- Nicht verifizierbare Einstellungen blockieren automatische Freigaben.

> [!TIP]
> **Vier-Augen-Prinzip:** Wenn Einreichung und Freigabe durch unterschiedliche Personen erfolgen sollen, ordnen Sie Requestor- und Approver-Rolle **disjunkten Entra-Gruppen** zu. Die Anwendung erzwingt das nicht technisch – ein Mitglied beider Gruppen könnte seine eigene Einreichung freigeben.

<!-- -->

> [!NOTE]
> „Keine Bedenken erkannt“ ist **keine Sicherheitsgarantie**. Die Verantwortung für den Code bleibt beim Einreicher und bei einer manuellen Freigabe auch beim Approver.

## 6. Rollen

Rollen werden über Microsoft-Entra-Sicherheitsgruppen vergeben. Verschachtelte Gruppen werden berücksichtigt, Mehrfachmitgliedschaften kombinieren die Rechte. Die Rechte werden alle 30 Sekunden neu geprüft.

| Rolle | Seite | Darf … |
| --- | --- | --- |
| **Code-Signing Requestor** | `/check-in` | Dateien einreichen, eigene Check-ins verfolgen und signierte Dateien herunterladen |
| **Approver** | `/approvals` | ausstehende Freigaben sehen und mit Approval oder Deny entscheiden |
| **Auditor** (Audit.Reader) | `/audit` | alle Check-ins durchsuchen und den vollständigen Audit-Trail lesen (schreibgeschützt) |
| **Administrator** | `/admin` | Modell, Zertifikate, Gruppen, Freigaberegeln, Zeitstempel, E-Mail und WORM konfigurieren |

Administrator ist, wer eine aktive Azure-Rolle **Owner** oder **Contributor** auf der Resource Group (oder der übergeordneten Subscription) hat.

> [!IMPORTANT]
> Azure-Administrationsrechte verleihen **keine** Requestor-, Approver- oder Auditor-Rechte in der Anwendung. Diese Rollen werden ausschließlich über die konfigurierten Entra-Gruppen vergeben.

## 7. Voraussetzungen

### Arbeitsplatz für Installation und Update

- Windows, Linux oder macOS mit **PowerShell 7.4** oder neuer
- **Azure CLI** (aktuelle Version), angemeldet mit `az login`
- **Kein lokales Node.js und kein npm erforderlich**, wenn das fertige Installationspaket verwendet wird. Node.js 24 bleibt die Laufzeitumgebung in Azure; Entwicklung und eigener Paketbau benötigen weiterhin Node.js und npm.
- Netzwerkzugriff auf **Azure**; **GitHub** nur, um das Release-ZIP herunterzuladen. Die Worker-Images werden weiterhin in Azure Container Registry gebaut; dort werden deren Abhängigkeiten heruntergeladen.

### Azure

- [ ] Aktive Subscription in der Azure Public Cloud; das CLI-Konto liegt im selben Tenant (ggf. `az account set --subscription <GUID>`).
- [ ] Rechte zum Erstellen von Resource Groups, Deployments und Rollenzuweisungen – z. B. **Owner** der Subscription – sowie Lesezugriff auf alle VNets der Subscription (Prüfung auf Adresskonflikte).
- [ ] Registrierte bzw. registrierbare Ressourcenanbieter, u. a. `Microsoft.Web`, `Microsoft.Storage`, `Microsoft.CognitiveServices`, `Microsoft.Network`, `Microsoft.App`, `Microsoft.ContainerRegistry`, `Microsoft.KeyVault`.
- [ ] In der Zielregion (Standard `germanywestcentral`) ist mindestens ein allgemein verfügbares OpenAI-Modell mit Chat Completions, **Structured Outputs** und ausreichender Quota für die SKU `DataZoneStandard` verfügbar. Der Installer wählt das Modell automatisch; die Verarbeitung bleibt in der EU-Datenzone.
- [ ] Ein freier privater IPv4-Adressbereich `/24` (Standard `172.16.0.0/24`), der sich nicht mit vorhandenen VNets überschneidet.

### Microsoft Entra ID

- [ ] Rechte zum Anlegen einer App-Registrierung und eines Service Principals.
- [ ] Administratorzustimmung für die beiden Microsoft-Graph-Anwendungsberechtigungen **GroupMember.ReadBasic.All** und **Group.ReadBasic.All**.
- [ ] Entra-Sicherheitsgruppen für Requestor, Approver und Auditor (können auch nach der Installation angelegt und zugeordnet werden).
- [ ] Optional: Microsoft Authenticator für kennwortlose Anmeldung.

### Signierung

- [ ] Ein Code-Signing-Zertifikat einer internen oder öffentlichen CA (RSA ≥ 2048 Bit, Code-Signing-EKU), das auf den Zielsystemen vertrauenswürdig ist – oder die Möglichkeit, eines über einen CSR anzufordern (siehe [Konfiguration](#102-code-signing-zertifikat-bereitstellen)).

### Kosten und Freigaben

Laufende Kosten entstehen für App Service B1, Storage, Private Endpoints/DNS, Container Registry, Job-Laufzeiten, Key Vault und die KI-Nutzung (je Analyse sowie kleine Testaufrufe). Datenverarbeitung, Region und Modellnutzung für internen Quellcode müssen in Ihrer Organisation fachlich freigegeben sein.

## 8. Installation per Skript

Die Installation erfolgt in drei Schritten: **Paket herunterladen → Installer ausführen → Anwendung konfigurieren.**

### 7.1 Installationspaket herunterladen

1. Das fertige **Installations-ZIP** aus den [GitHub Releases](https://github.com/Kili69/automated-codesigning/releases) herunterladen.
   > ⚠️ Nicht **Source code (zip)** verwenden – dieses Archiv enthält nur den Quellcode, nicht das gebaute Installationspaket.
2. Das ZIP vollständig in einen lokalen Ordner entpacken.
3. In PowerShell in den Ordner wechseln, in dem `package-manifest.json` liegt. Alle weiteren Befehle werden aus diesem Ordner ausgeführt.

Das Paket enthält die gebaute Anwendung, Skripte, Bicep-Vorlagen, Dockerfiles und unter `artifacts/web.zip` das fertige Web-Deployment einschließlich aller Laufzeitabhängigkeiten. **Git, Node.js, npm, ein Repository-Klon oder ein eigener Paketbau sind nicht nötig.** Die Skripte prüfen alle Paketdateien einschließlich des Web-ZIP anhand der SHA-256-Hashes im Manifest und rollen dieses ZIP unverändert aus. Ein danebenliegendes Quell-Repository wird weder gebaut noch getestet.

Benötigt wird Paketformat **v2**. Ältere Pakete müssen mit dem aktualisierten Paketbau neu erzeugt werden; ein bloßes Austauschen der Installationsskripte reicht nicht.

Für Entwicklung und eigenen Paketbau siehe [Entwicklerdokumentation](DEVELOPER.md#reading-and-running-the-project).

### 7.2 Installer ausführen

`scripts\install-codesigning.ps1` erstellt Infrastruktur, Entra-App und Webanwendung einschließlich Analyse, Administration und Signaturdienst.

> [!TIP]
> Führen Sie den Installer zuerst mit **`-WhatIf`** aus. Dann laufen nur lesende Prüfungen und die ARM-Vorschau – es wird nichts erstellt oder verändert.

```powershell
az login
.\scripts\install-codesigning.ps1 `
  -SubscriptionId "<Subscription-GUID>" `
  -ResourceGroupName "RG-Codesigning" `
  -ResourceBaseName "codesigning" `
  -Location "germanywestcentral" `
  -NetworkCidr "172.16.0.0/24"
```

Fehlende Pflichtangaben fragt das Skript interaktiv ab. Vor der Bereitstellung zeigt es Ressourcennamen, ausgewähltes KI-Modell und Kosten an und bittet um Bestätigung.

| Parameter | Beschreibung | Standard |
| --- | --- | --- |
| `-SubscriptionId` | GUID der Ziel-Subscription. Ohne Angabe fragt das Skript nach. | – |
| `-ResourceGroupName` | Resource Group für alle Ressourcen der Lösung. | `RG-Codesigning` |
| `-ResourceBaseName` | Basisname für die Ressourcennamen (Pflicht bei Neuinstallation). 2–30 Zeichen: Buchstaben, Ziffern, einzelne Bindestriche; beginnt mit Buchstabe, endet mit Buchstabe oder Ziffer. | Vorschlag `codesigning` |
| `-Location` | Azure-Region. Ein geeignetes Modell und freie Quota müssen dort verfügbar sein. | `germanywestcentral` |
| `-NetworkCidr` | Privater `/24`-Adressbereich, darf sich nicht mit vorhandenen VNets überschneiden. | `172.16.0.0/24` |
| `-SiteTitle` | Angezeigter Website-Titel (1–100 Zeichen). | `Automated Code signature` |
| `-BackgroundImagePath` | Eigenes Hintergrundbild (PNG, JPEG, WebP, max. 5 MiB). | weißer Hintergrund |
| `-LogoIconPath` | Eigenes Logo im Seitenfuß (PNG, JPEG, WebP, max. 5 MiB). | mitgeliefertes Yeti-Icon |
| `-WhatIf` | Nur Prüfungen und ARM-Vorschau, keine Änderungen. | – |
| `-Approve` | Bestätigt Kosten, Providerregistrierungen, neue Entra-Objekte, Bereitstellung und **beide** Graph-Berechtigungen ohne Rückfrage (für unbeaufsichtigte Läufe). Ohne `-Approve` wird die Graph-Zustimmung mit der Eingabe `GRAPH` abgefragt. | – |

<details>
<summary><b>Wie werden die Ressourcennamen gebildet?</b></summary>

Aus dem Basisnamen und einer stabilen zwölfstelligen Kennung (abgeleitet aus Subscription und Resource Group) entstehen typgerechte Namen. Beispiel für `codesigning`:

| Ressourcentyp | Abgeleiteter Name |
| --- | --- |
| Web-App / App-Service-Plan | `app-codesigning-<Kennung>` / `asp-codesigning-<Kennung>` |
| Storage Account | `stcodesignin<Kennung>` (nur Kleinbuchstaben/Ziffern, max. 24 Zeichen) |
| Key Vault | `kv-codesign-<Kennung>` (max. 24 Zeichen) |
| Container Registry | `crcodesigning<Kennung>` (ohne Bindestriche) |
| Foundry / VNet | `ai-codesigning-<Kennung>` / `vnet-codesigning-<Kennung>` |
| Analyse- / Signatur-Job | `job-pssa-codesigning-<Kennung>` / `job-signing-codesigning-<Kennung>` |

- Für Storage und Key Vault werden Bindestriche entfernt und der Basisname bei Bedarf auf zehn bzw. acht Zeichen gekürzt; die Kennung bleibt vollständig.
- Auch Identitäten, Private Endpoints und die Container-Apps-Umgebung erhalten abgeleitete Namen. Systemvorgenebene DNS-Zonen und interne Container-/Subnetznamen bleiben unverändert.
- Der Basisname wird als Resource-Group-Tag `CodeSigningBaseName` gespeichert und bei Wiederholungen automatisch übernommen; ein abweichender Basisname wird abgewiesen.
- **Bestehende Installationen ohne diesen Tag** behalten ihre bisherigen Namen. Bei erneuten Aufrufen `-ResourceBaseName` weglassen.

</details>

<details>
<summary><b>Wie wählt der Installer das KI-Modell?</b></summary>

- Bei einer Neuinstallation wählt der Installer das erste geeignete Modell in der Katalogreihenfolge mit bestätigter Structured-Outputs-Unterstützung, gültiger Kapazität und freier Quota für die EU-Datenzone. Modellname und Version müssen nicht angegeben werden.
- Die Auswahl wird vor der Bereitstellung angezeigt. Ist kein geeignetes Modell verfügbar, bricht die Installation ab, ohne auf eine andere Region auszuweichen.
- Die initiale Kapazität entspricht dem Azure-Standard.
- Erneute Installer-Aufrufe behalten das bestehende `code-review`-Modell und dessen Kapazität bei.
- Modell und Kapazität lassen sich später in der **Administration** ändern.

</details>

Neue Installationen starten **ohne Rollengruppen**. Normale Benutzer sehen deshalb zunächst keine Funktionen – das ist erwartet. Weiter geht es mit der [Konfiguration](#10-konfiguration-nach-der-installation).

## 9. Installation per Pipeline

Statt manuell lässt sich das **fertige Release-ZIP** auch über Azure DevOps oder GitHub Actions installieren. Die Pipeline lädt das Release, prüft es und ruft denselben Installer mit `-Approve` auf.

### Einmalige Vorbereitung durch einen Administrator

1. **Deployment-Identität** mit **Workload Identity Federation (OIDC)** anlegen – ohne Client-Secret, mit den Azure-Rechten aus den [Voraussetzungen](#7-voraussetzungen). Das ist nicht die spätere Web-App-Identität.
2. Für die unbeaufsichtigte Entra-App-Erstellung benötigt diese Identität die Graph-Anwendungsrechte **`Application.ReadWrite.All`** und **`AppRoleAssignment.ReadWrite.All`** (administrativ bestätigt).
   > [!CAUTION]
   > Diese Rechte sind mandantenweit und hochprivilegiert. Nur in geschützten Installationspipelines verwenden – keine ungeprüften Pull Requests und keine fremden Releases ausführen. Die Web-App selbst erhält weiterhin nur die beiden Gruppen-Leserechte.
3. Bei privaten Releases einen **Release-Lesetoken** als geschütztes Secret hinterlegen. Niemals Token oder Zertifikatskennwörter in YAML schreiben.
4. **Environment-Freigaben**, geschützte Branches und den Zugriff auf die Service Connection einrichten.
5. Der Agent braucht **PowerShell 7.4+, Azure CLI und GitHub CLI (`gh`)**, aber kein Node.js oder npm. Pipeline-Identität und Subscription müssen im selben Tenant liegen.

Release-Tag, exakter ZIP-Assetname, Subscription, Region und ein überschneidungsfreies Netzwerk müssen bewusst vorgegeben werden. Der Installer prüft zusätzlich alle Paketdateien gegen das SHA-256-Manifest.

### Azure DevOps Pipelines

1. Azure-Resource-Manager-Service-Connection mit **Workload Identity Federation** anlegen (im Beispiel `codesigning-install`).
2. Environment `codesigning-install` mit manueller Freigabe schützen.
3. Variablen `ReleaseTag`, `ReleaseAsset` (exakter Name des Installations-ZIP), `AzureSubscriptionId` und das geheime `ReleaseReadToken` anlegen; Region und Netzwerk prüfen.

<details>
<summary><b>Beispiel-YAML für Azure DevOps</b></summary>

```yaml
trigger: none
pr: none
pool:
  vmImage: ubuntu-latest
jobs:
- deployment: Install
  environment: codesigning-install
  strategy:
    runOnce:
      deploy:
        steps:
        - checkout: self
        - task: AzureCLI@2
          inputs:
            azureSubscription: codesigning-install
            scriptType: pscore
            scriptLocation: inlineScript
            inlineScript: |
              $ErrorActionPreference = 'Stop'
              $download = Join-Path $env:AGENT_TEMPDIRECTORY ([guid]::NewGuid().ToString('N'))
              New-Item -ItemType Directory -Path $download | Out-Null
              gh release download $env:RELEASE_TAG --repo Kili69/automated-codesigning --pattern $env:RELEASE_ASSET --dir $download
              if ($LASTEXITCODE -ne 0) { throw 'Release download failed' }
              $zip = @(Get-ChildItem -LiteralPath $download -Filter '*.zip')
              if ($zip.Count -ne 1) { throw 'Exactly one installation ZIP required' }
              $package = Join-Path $download 'package'
              Expand-Archive -LiteralPath $zip[0].FullName -DestinationPath $package
              $manifest = @(Get-ChildItem -LiteralPath $package -Recurse -Filter package-manifest.json)
              if ($manifest.Count -ne 1) { throw 'Exactly one package manifest required' }
              $installer = Join-Path $manifest[0].DirectoryName 'scripts/install-codesigning.ps1'
              & $installer -SubscriptionId $env:SUBSCRIPTION_ID -ResourceGroupName RG-Codesigning `
                -ResourceBaseName codesigning -Location germanywestcentral -NetworkCidr '172.16.0.0/24' -Approve
          env:
            GH_TOKEN: $(ReleaseReadToken)
            RELEASE_TAG: $(ReleaseTag)
            RELEASE_ASSET: $(ReleaseAsset)
            SUBSCRIPTION_ID: $(AzureSubscriptionId)
```

</details>

### GitHub Actions

1. Für die Deployment-Identität eine föderierte Anmeldeinformation mit dem Subject `repo:<Organisation>/<Pipeline-Repository>:environment:codesigning-install` anlegen.
2. Im geschützten GitHub-Environment `codesigning-install` die Variablen `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` und `AZURE_SUBSCRIPTION_ID` setzen.
3. Bei privaten Releases zusätzlich `RELEASE_READ_TOKEN` als Secret mit reinem Lesezugriff auf das Release-Repository hinterlegen.

<details>
<summary><b>Beispiel-Workflow für GitHub Actions</b></summary>

```yaml
name: Install codesigning
on:
  workflow_dispatch:
    inputs:
      release_tag:
        description: Freigegebener Release-Tag
        required: true
      release_asset:
        description: Genauer Name des Installations-ZIP
        required: true
permissions:
  contents: read
  id-token: write
jobs:
  install:
    runs-on: ubuntu-latest
    environment: codesigning-install
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - name: Install trusted release
        shell: pwsh
        env:
          GH_TOKEN: ${{ secrets.RELEASE_READ_TOKEN || github.token }}
          RELEASE_TAG: ${{ inputs.release_tag }}
          RELEASE_ASSET: ${{ inputs.release_asset }}
          SUBSCRIPTION_ID: ${{ vars.AZURE_SUBSCRIPTION_ID }}
        run: |
          $ErrorActionPreference = 'Stop'
          $download = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N'))
          New-Item -ItemType Directory -Path $download | Out-Null
          gh release download $env:RELEASE_TAG --repo Kili69/automated-codesigning --pattern $env:RELEASE_ASSET --dir $download
          if ($LASTEXITCODE -ne 0) { throw 'Release download failed' }
          $zip = @(Get-ChildItem -LiteralPath $download -Filter '*.zip')
          if ($zip.Count -ne 1) { throw 'Exactly one installation ZIP required' }
          $package = Join-Path $download 'package'
          Expand-Archive -LiteralPath $zip[0].FullName -DestinationPath $package
          $manifest = @(Get-ChildItem -LiteralPath $package -Recurse -Filter package-manifest.json)
          if ($manifest.Count -ne 1) { throw 'Exactly one package manifest required' }
          $installer = Join-Path $manifest[0].DirectoryName 'scripts/install-codesigning.ps1'
          & $installer -SubscriptionId $env:SUBSCRIPTION_ID -ResourceGroupName RG-Codesigning `
            -ResourceBaseName codesigning -Location germanywestcentral -NetworkCidr '172.16.0.0/24' -Approve
```

</details>

**Bestehende Installation per Pipeline aktualisieren:** das gewünschte Release laden und statt des Installers `scripts/Update-Azure.ps1 -Approve` ausführen. Gruppen, Bilder und Einstellungen bleiben erhalten. Bei älteren Installationen ohne Basisnamen keinen neuen Basisnamen erzwingen.

Nach jeder Pipeline-Installation die Anmeldung und die Gruppenfunktion mit echten Benutzern prüfen – die Deployment-Identität ersetzt keinen interaktiven Administrator. Die [Konfiguration](#10-konfiguration-nach-der-installation) ist identisch.

## 10. Konfiguration nach der Installation

Öffnen Sie die Anwendung unter `https://<App-Name>.azurewebsites.net/`, melden Sie sich mit einem Konto mit Azure-Rolle **Owner** oder **Contributor** auf der Resource Group an und wählen Sie **Administration**. Eine Rollenzuweisung nur auf einer einzelnen Ressource reicht nicht aus.

Die Administration hat die Tabs **Allgemein → Zertifikate → Gruppen → Analyse** (englisch: *General → Certificates → Groups → Analysis*) sowie den schreibgeschützten Tab **Betriebsprotokoll**.

### Checkliste

| # | Schritt | Tab | Pflicht |
| --- | --- | --- | --- |
| 1 | [KI-Modell und Kapazität prüfen](#101-ki-modell-und-kapazität) | Analyse | empfohlen |
| 2 | [Code-Signing-Zertifikat bereitstellen](#102-code-signing-zertifikat-bereitstellen) | Zertifikate | **ja** |
| 3 | [Rollengruppen zuordnen](#103-rollengruppen-zuordnen) | Gruppen | **ja** |
| 4 | [Freigaberegel (Slider) festlegen](#104-freigaberegel-festlegen) | Analyse | **ja** |
| 5 | [Zeitstempelserver einrichten](#105-zeitstempelserver-einrichten) | Zertifikate | empfohlen |
| 6 | [E-Mail-Benachrichtigungen](#106-e-mail-benachrichtigungen) | Allgemein | optional |
| 7 | [Audit-Daten per WORM schützen](#107-audit-daten-per-worm-schützen) | Allgemein | optional |
| 8 | [Branding anpassen](#108-branding-anpassen) | – (Skript) | optional |
| 9 | [Scanner aktuell halten](#109-scanner-aktuell-halten) | Analyse | empfohlen |
| 10 | [Betriebsprotokoll einrichten](#1010-betriebsprotokoll-einrichten-optional) | Betriebsprotokoll | optional |
| 11 | [Worker-Startmodus und Intervall](#1011-ereignisgesteuerte-worker-opt-in) | Allgemein (einmalige Rechtefreigabe per Bicep) | optional |

> Die Screenshots zeigen die **englische Oberfläche mit synthetischen Beispieldaten**. Über den kompakten **DE/EN-Schalter** oben rechts wechseln Sie die Sprache; die aktive Sprache ist blau hervorgehoben. Bilder lassen sich zum Vergrößern anklicken.

### 10.1 KI-Modell und Kapazität

1. Im Tab **Analyse** unter **Sprachmodell fuer die Sicherheitsanalyse** zeigt die Statusanzeige das aktive Deployment, Modell mit Version und die bestätigte Kapazität (in Azure-SKU-Einheiten). Ohne bestätigte Daten steht dort **Nicht bestaetigt**.
2. Unter **Modell / Version / Deployment oder Bereitstellungs-SKU** ein vorhandenes Deployment oder einen geeigneten Eintrag aus dem Azure-Modellkatalog wählen. Gesperrte Einträge nennen den Grund.
3. Die **Modellkapazitaet** innerhalb der angezeigten Azure-Grenzen einstellen.
4. Für ein neues Modell **Analysemodell bereitstellen, testen und speichern** wählen und die Kosten bestätigen. Das Modell wird erst nach erfolgreichem Test aktiv.
   Nur die Kapazität eines bestehenden Deployments ändern: Deployment wählen und **Kapazitaet des bestehenden Deployments speichern**.
5. Ergebnis in der Statusanzeige bzw. über **Modellkatalog neu laden** kontrollieren.

Die Modellwahl gilt nur für **neue** Check-ins; laufende und historische Analysen behalten ihr Modell.

[![KI-Modell, Version und Kapazität](docs/images/configuration-model-en.png)](docs/images/configuration-model-en.png)

<details>
<summary><b>Details zu Modellwahl, Datenzone und Berechtigungen</b></summary>

- Bevorzugt werden EU-Datenzone bzw. regionale Standard-SKU. `ANALYSIS_MODEL_ALLOW_GLOBAL=true` erlaubt zusätzlich GlobalStandard – und damit Verarbeitung außerhalb der EU.
- Neue Modelle werden mit der angezeigten Version, SKU und Kapazität bereitgestellt und über die Azure-OpenAI-v1-API mit einer kleinen synthetischen Structured-Outputs-Anfrage getestet. Ohne erfolgreichen Test wird nichts ausgewählt; fehlgeschlagene Bereitstellungen bleiben zur Prüfung in Azure.
- Es werden weder andere Konten/Regionen gewählt noch bestehende Deployments ersetzt. Neue Deployments verwenden `NoAutoUpgrade`.
- Kapazitätsänderungen werden gegen Azure-Grenzen und freie Quota geprüft und benötigen eine ausdrückliche Kostenbestätigung; kurzfristige Auswirkungen auf laufende Anfragen sind möglich.
- Bereitstellung und Auswahl werden auditiert.
- Die Web-Identität benötigt Deployment-Schreibrechte ausschließlich auf ihrem Foundry-Konto und **Cognitive Services Usages Reader** auf der Subscription (nur Quota-Lesen). Diese Rechte werden durch die Infrastrukturvorlagen vergeben.
- Weitere Informationen: [Modellübersicht von Microsoft](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure) · [Azure-OpenAI-Preise](https://azure.microsoft.com/en-us/pricing/details/azure-openai/). SKU-Kapazität ist eine Durchsatzeinstellung, kein Pauschalpreis.

</details>

### 10.2 Code-Signing-Zertifikat bereitstellen

Ohne gültiges Code-Signing-Zertifikat wird nicht signiert. Es gibt zwei Wege – **Weg A ist empfohlen**, weil der private Schlüssel dabei nie außerhalb des Key Vault existiert.

#### Weg A: Zertifikat per CSR anfordern (empfohlen)

1. Tab **Zertifikate** → **Code-Signing-Zertifikate** → **Zertifikatsrequest erstellen**.
2. Zertifikatsnamen (1–64 Zeichen), Common Name, Organisation, Land, RSA-Schlüssellänge und gewünschte Gültigkeit angeben. Weitere Betreffsfelder sind optional; die tatsächliche Gültigkeit bestimmt die CA.
3. **Request im Key Vault erstellen** wählen. Der Schlüssel entsteht nicht exportierbar im Key Vault (`exportable=false`), der CSR wird automatisch heruntergeladen (erneut über **CSR herunterladen**).
4. CSR bei der internen oder öffentlichen CA mit einer Code-Signing-Vorlage einreichen – für Microsoft AD CS siehe unten.
5. Beim ausstehenden Request **Signierte Antwort importieren** wählen und die ausgestellte öffentliche **CER/CRT-Datei oder PEM-Kette** importieren (kein CSR, P7B oder PFX). Sie muss zum privaten Schlüssel des Requests passen und die Code-Signing-EKU enthalten.

[![CSR-Dialog mit Zertifikatsname und Betreff](docs/images/configuration-csr-en.png)](docs/images/configuration-csr-en.png)

<details>
<summary><b>CSR bei Microsoft AD CS einreichen</b></summary>

Der von Key Vault erzeugte CSR enthält keine Microsoft-Zertifikatsvorlage. Der Fehler **0x80094801 / CERTSRV_E_NO_CERT_TYPE** bedeutet, dass AD CS die Vorlagenangabe benötigt – der CSR muss nicht neu erstellt werden. Geben Sie die Vorlage beim Einreichen an:

```powershell
certreq -submit -attrib "CertificateTemplate:CodeSigning" ".\request.csr" ".\signed.cer"
```

- `CodeSigning` durch den **internen Vorlagennamen** (nicht den Anzeigenamen) Ihrer Code-Signing-Vorlage ersetzen.
- Die Vorlage muss die Code-Signing-EKU (`1.3.6.1.5.5.7.3.3`) und **Betreff in der Anforderung angeben** erlauben; der Benutzer braucht Lese- und Registrierungsrechte.
- Stellt die CA den Request zur Genehmigung zurück: nach Freigabe mit `certreq -retrieve <Request-ID> ".\signed.cer"` abholen.
- Anschließend nur `signed.cer` (oder eine PEM-Kette) über **Signierte Antwort importieren** zuordnen. `certreq -accept` ist nicht nötig – der Schlüssel bleibt im Key Vault.

Details: [Microsoft-Dokumentation zu certreq](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1).

</details>

#### Weg B: Vorhandenes PFX importieren

1. Unter **Vorhandenes PFX importieren** eine `.pfx`- oder `.p12`-Datei (max. 512.000 Bytes) wählen – der Importdialog öffnet sich.
2. Kennwort eingeben und **Kennwort pruefen** wählen (bei kennwortlosem PFX leer lassen). Bei falschem Kennwort erscheint **Falsches Passwort**; der Dialog bleibt offen. Die Prüfung selbst legt nichts im Key Vault an.
3. Nach erfolgreicher Prüfung den Zertifikatsnamen (1–64 Zeichen) eingeben und **Zertifikat importieren** bestätigen.
4. In der Zertifikatsliste Status **READY** und den Schlüsselschutz prüfen.

Bis zum Start des Imports können Sie mit **Abbrechen** oder Escape abbrechen. PFX und Kennwort werden weder in Blob Storage noch in Logs gespeichert; vorhandene PFX-Kopien außerhalb des Vaults müssen Sie weiterhin sicher verwahren.

| 1. Kennwort prüfen | 2. Name eingeben und importieren |
| --- | --- |
| [![PFX-Kennwortprüfung](docs/images/configuration-pfx-password-en.png)](docs/images/configuration-pfx-password-en.png) | [![Zertifikatsname nach erfolgreicher Prüfung](docs/images/configuration-pfx-name-en.png)](docs/images/configuration-pfx-name-en.png) |

> [!NOTE]
> Der erfolgreiche Import eines gültigen, geschützten Zertifikats **aktiviert den Signaturworkflow** automatisch und dauerhaft (mit Audit-Eintrag). Danach werden auch bereits freigegebene, wartende Einreichungen signiert. Eine Kennwortprüfung oder ein CSR allein aktiviert nichts. Bei unklaren Fehlern zuerst den Status neu laden, nicht blind erneut importieren.

**Weitere Zertifikatsfunktionen:** Löschen nur mit exakt wiederholtem Namen (Soft Delete). Abgelaufene oder nicht gefundene Zertifikate lassen sich keiner Gruppe zuordnen.

### 10.3 Rollengruppen zuordnen

Im Tab **Gruppen** unter **Berechtigte Entra-Gruppen** vorhandene Entra-Sicherheitsgruppen je Rolle hinzufügen:

1. **Gruppenname oder Objekt-ID** eingeben. Für die Namenssuche mindestens zwei Zeichen des Namensanfangs eingeben und **Gruppe suchen** wählen. Bei mehreren Treffern öffnet sich ein Dialog mit Namen und Objekt-IDs – genau eine Gruppe markieren und **Auswahl uebernehmen**.
2. Mit dem Hinzufügen-Button der jeweiligen Rolle speichern:
   - **Code-Signing Requestor** – wer Dateien einreichen darf
   - **Approver** – wer manuelle Freigaben erteilt
   - **Auditor** – wer alle Vorgänge lesend prüfen darf
3. **Optional – Zertifikat je Requestor-Gruppe:** Gruppe in der Liste auswählen, unter **Signaturzertifikat der ausgewaehlten Gruppe** ein Zertifikat wählen und **Zertifikatszuordnung speichern**. Ohne Zuordnung gilt **Standard: Zertifikat mit der laengsten Laufzeit**.
4. Benutzer in Entra den Gruppen hinzufügen – die Anwendung verändert keine Gruppenmitgliedschaften.

[![Rollengruppen mit optionaler Zertifikatszuordnung](docs/images/configuration-groups-en.png)](docs/images/configuration-groups-en.png)

Gut zu wissen:

- Je Rolle bis zu **zehn Gruppen**. Eine **leere Liste sperrt die Rolle**.
- Änderungen werden sofort gespeichert und auditiert. Intern werden ausschließlich Objekt-IDs verwendet.
- Die Suche zeigt höchstens 20 Treffer; ggf. Suchbegriff eingrenzen.
- Die Zertifikatszuordnung gilt ab dem nächsten Check-in und wird beim Check-in **fest an die Einreichung gebunden**.
- Ist ein Benutzer Mitglied mehrerer Requestor-Gruppen mit **unterschiedlichen** Zertifikaten, wird sein Check-in abgelehnt, bis die Zuordnung eindeutig ist.
- Gruppenänderungen können wegen eines kurzen Caches verzögert wirken.
- Entfernen: gespeicherte Gruppe auswählen und **Ausgewaehlte Gruppe entfernen**.

### 10.4 Freigaberegel festlegen

Im Tab **Analyse** unter **Freigabe vor der Signierung** den Slider **Automatische Signierung** einstellen. Die Bedeutung der fünf Stufen ist in [Abschnitt 5](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist) beschrieben.

> [!TIP]
> Für den Einstieg empfiehlt sich **Manuelles Approval** oder **Geringes Risiko**. Lockern Sie die Regel erst, wenn Sie Erfahrung mit den Bewertungen Ihrer Skripte gesammelt haben.

<details>
<summary><b>Hinweise für bestehende Installationen</b></summary>

- Die frühere Checkbox „Automatische Signierung“ entspricht im aktivierten Zustand (auch ohne gespeicherten Wert) **Mittleres Risiko**, im deaktivierten Zustand **Manuelles Approval**.
- Web, Signaturdienst und Analyse-Worker müssen gemeinsam auf die neue Version aktualisiert sein, bevor Slider-Einstellungen gespeichert werden.
- Die Signaturdienst-Identität benötigt Leserechte auf den Container `configuration`.

</details>

### 10.5 Zeitstempelserver einrichten

1. Tab **Zertifikate** → **Zeitstempel (RFC 3161)**: URL eines RFC-3161-Servers eintragen, z. B. `http://timestamp.digicert.com`. Zugangsdaten und URL-Fragmente sind nicht erlaubt.
2. **Zeitstempelserver speichern** – die Anwendung sendet eine Testanfrage (nur ein Zufalls-Hashwert) und speichert nur bei gültiger Antwort.
3. Die Einstellung gilt ab dem nächsten Check-in. Ein leeres Feld deaktiviert Zeitstempel.

Als selbst gehostete Zeitstempelstelle (TSA) eignet sich beispielsweise [Kili69/yeti-time-stamping](https://github.com/Kili69/yeti-time-stamping), ein anonymer RFC-3161-Dienst. Trage z. B. `https://tsa.example.test/tsa` ein und ersetze den Beispielhostnamen durch den deiner Installation. Der Endpunkt muss sowohl von der Web-App (Testanfrage) als auch vom Signatur-Job erreichbar sein.

[![RFC-3161-Zeitstempelserver](docs/images/configuration-timestamp-en.png)](docs/images/configuration-timestamp-en.png)

Schlägt der Zeitstempel beim Signieren fehl, wird die Datei **ohne Zeitstempel signiert** und trotzdem bereitgestellt; Check-in-, Approver- und Auditor-Seite zeigen dann eine Warnung.

### 10.6 E-Mail-Benachrichtigungen

Unter **Allgemein → E-Mail** stehen **Kein E-Mail-Versand** (Standard), **Exchange Online** und **SMTP** zur Wahl.

**Was wird verschickt?**

- **An den Einreicher:** nach Signierung oder Ablehnung eine englische E-Mail mit Dateiname, Check-in-Zeitpunkt (UTC), Check-in-ID, Approver und dessen Bemerkung – bei Erfolg mit Downloadlink. Automatische Freigaben sind als Systemfreigabe gekennzeichnet. Keine Anhänge, keine anonymen Links: Der Download erfordert weiterhin die Anmeldung als Einreicher.
- **An die Genehmiger-Adresse** (Postfach oder Verteiler): pro wartendem Check-in **einmal** eine Nachricht mit Link zur Approval-Seite. Keine Erinnerungen. Leer lassen deaktiviert diese Benachrichtigung. Eine E-Mail erteilt keine Approver-Rechte.

**Test:** **Test-E-Mail senden...** verwendet die aktuellen, auch nicht gespeicherten Eingaben, ohne die Konfiguration zu aktivieren. „Angenommen“ bedeutet nicht „zugestellt“. Änderungen werden erst mit **E-Mail-Einstellungen speichern** übernommen.

#### Variante Exchange Online

Exchange Online ist erst wählbar, nachdem das mitgelieferte Skript [`Setup-Email.ps1`](scripts/Setup-Email.ps1) erfolgreich gelaufen ist. Es richtet ein Sender-Postfach ein und berechtigt die Managed Identity des Signaturdienstes **nur für genau dieses Postfach** – ohne Kennwörter oder Client-Secrets.

```powershell
# Einmalig, falls das Modul fehlt (das Setup installiert nichts automatisch)
Install-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -Scope CurrentUser
az login

# Vollständige Hilfe (englisch)
Get-Help .\scripts\Setup-Email.ps1 -Full

# Erst prüfen, dann ausführen
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com" -WhatIf
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com"
```

Danach in **Administration → Allgemein → E-Mail** auf **Einstellungen neu laden** klicken, **Exchange Online** wählen, den (schreibgeschützten) Absender prüfen, die Genehmigeradresse eintragen, testen und speichern. Exchange-Berechtigungen können **30 Minuten bis zwei Stunden** brauchen, bis sie wirken.

**Voraussetzungen für das Setup:** PowerShell 7.4+, Azure CLI mit Leserechten auf die Installation, Modul **ExchangeOnlineManagement ≥ 3.5.0**, Exchange-Administrationsrechte (**Organization Management** oder gleichwertig), Entra-Rechte für die Graph-Zustimmung (z. B. **Privileged Role Administrator**) sowie **`Microsoft.Resources/tags/write`** auf dem Signatur-Job (z. B. **Tag Contributor**). **Azure Owner/Contributor allein genügt nicht.**

<details>
<summary><b>Exchange Online: Details zum Setup-Skript</b></summary>

**Was das Setup vergibt – und nur das:**

- Microsoft Graph **`User.Read.All`** an die Signer-Managed-Identity, um `id`, `displayName` und `mail` der betroffenen Benutzer zu lesen (tenantweite Profil-Leseberechtigung, bewusst zu genehmigen). Siehe [Microsoft Graph: Benutzer lesen](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0).
- Exchange **`Application Mail.Send`** über einen Management Scope für die Objekt-ID **genau dieses Absenderpostfachs**, inkl. positivem und – wenn möglich – negativem Berechtigungstest. Kein tenantweites `Mail.Send`, keine Kennwörter, Client-Secrets oder Postfachdelegierungen. Siehe [Exchange Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).

**Ablauf:**

- Das Skript ermittelt Subscription, Resource Group und Managed Identity automatisch über die Tags der Lösung und den Signatur-Job. Ohne `-SubscriptionId` muss das erkannte Ziel mit `Y` bestätigt werden; bei mehreren Installationen bricht es ab und nennt die Ziele (`-SubscriptionId` und `-ResourceGroupName` ergänzen).
- Es fragt Absender- und Genehmigeradresse ab und prüft sie sofort (Syntax, akzeptierte Domäne des Tenants, Postfachtyp). Eine Absenderdomäne, die keine akzeptierte Domäne ist, führt vor jeder Änderung zum Abbruch.
- Es erstellt ein **Shared Mailbox**-Absenderpostfach oder verwendet ein vorhandenes Postfach mit genau dieser Adresse. Bestehende Postfächer werden nicht konvertiert oder umbenannt. Ein Shared Mailbox benötigt bis 50 GB üblicherweise keine eigene Lizenz.
- Die Genehmigeradresse wird nur geprüft und als Vorschlag ausgegeben; dafür werden keine Postfächer oder Rechte geändert.
- Vor Änderungen verlangt das Skript die Bestätigung **EMAIL** (oder `-Approve`). `-WhatIf` benötigt die Anmeldungen, ändert aber nichts.
- Nach allen Prüfungen veröffentlicht es einen Setup-Nachweis in den `CodeSigningEmail*`-Tags des Signatur-Jobs. Die Anwendung gleicht bei jedem Speichern und Testen von Exchange Installation, Tenant, Client-ID und Managed Identity gegen diesen Nachweis ab.
- Der Nachweis ist ein Prüfzeitpunkt, keine laufende Überwachung. Nach Berechtigungsänderungen, einem Identitätswechsel oder wenn eine Infrastruktur-Neubereitstellung die Tags entfernt, das Setup erneut ausführen. Kompatible Objekte werden wiederverwendet.

**Exchange-Organisationsanpassung:** Ist `(Get-OrganizationConfig).IsDehydrated` **True**, bricht das Setup ohne `-EnableOrganizationCustomization` ab. Mit diesem Schalter stimmt ein Exchange-Administrator der einmaligen, tenantweiten Ausführung von `Enable-OrganizationCustomization` zu (`-Approve` allein genügt nicht; `-WhatIf` führt sie nicht aus). Siehe [Microsoft: Enable-OrganizationCustomization](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/enable-organizationcustomization).

```powershell
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com" -EnableOrganizationCustomization
```

**Typische Fehler beim Setup:**

| Meldung / Situation | Lösung |
| --- | --- |
| Exchange-Sitzung `State: Broken` (trotz `TokenStatus: Active`) | Mit dem angezeigten `Disconnect-ExchangeOnline -ConnectionId '<ID>' -Confirm:$false` trennen oder neues PowerShell-Fenster öffnen und Setup erneut starten |
| Exchange-Befehle fehlen trotz Anmeldung | Exchange-Adminrolle (ggf. per PIM) aktivieren, in neuem Fenster neu anmelden. Auch `Connect-ExchangeOnline -CommandName` oder ein Befehlspräfix kann Befehle ausblenden |
| Absenderdomäne nicht akzeptiert | Adresse mit einer akzeptierten Domäne des Tenants verwenden |
| Resource Group nicht gefunden / keine Installation erkannt | Subscription und Resource Group prüfen bzw. explizit angeben |
| Abbruch nach teilweiser Ausführung | Vorhandene Postfächer und Service-Principal-Verweise prüfen und nicht löschen; beim erneuten Setup werden kompatible Objekte weiterverwendet. Vorhandene unbeschränkte Mail-Grants oder abweichende Scopes führen bewusst zum Abbruch |

Alle Fehler enden mit Exitcode **1**; vor dem ersten Schreibversuch werden keine Änderungen vorgenommen.

</details>

#### Variante SMTP

- **Server:** DNS-Name oder IP-Adresse (ohne Protokoll und Port), **Port** 1–65535.
- **TLS aktivieren** = verpflichtendes **STARTTLS** mit Zertifikatsprüfung, mindestens TLS 1.2 (üblicherweise Port 587 oder 25). Implizites TLS/SMTPS auf Port 465 wird nicht unterstützt.
- **Ohne TLS** ist die Verbindung unverschlüsselt – nur für ein bewusst eingerichtetes internes Relay ohne Kennwort gedacht.
- **Anmeldung** mit Benutzername/Kennwort erfordert TLS. Das Kennwort liegt ausschließlich im Key-Vault-Secret `codesigning-smtp-auth` und wird nie an den Browser zurückgegeben.
- Für die Auflösung der Empfängeradressen benötigt auch SMTP die Graph-Berechtigung **`User.Read.All`** für die Signer-Identität; diese tenantweite Profil-Leseberechtigung muss bewusst genehmigt werden. SMTP benötigt kein Exchange-Postfach und keine Exchange-Sendeberechtigung.

<details>
<summary><b>SMTP: weitere Details</b></summary>

- Ein leeres Kennwortfeld behält die gespeicherte Version nur, wenn Server, Port, TLS und Benutzername unverändert bleiben.
- Die Web-Identität darf ausschließlich dieses eine Secret setzen, die Signer-Identität es ausschließlich lesen – kein Zugriff auf Zertifikats-Secrets oder private Schlüssel ([Signing-Infrastruktur](infra/signing.bicep)). Bei bestehenden Installationen ist dafür eine gesonderte Infrastruktur-/RBAC-Aktualisierung nötig; ein reines Softwareupdate vergibt diese Rechte nicht.
- Loopback-, Link-local-, Multicast- und Azure-Plattformadressen sind als Ziel gesperrt; private Relays sind erlaubt.
- Azure-Netzwerkbeschränkungen (z. B. Port 25) und ausgehende Firewallregeln beachten.
- Technische Details: [Nodemailer SMTP](https://nodemailer.com/smtp) · [Key Vault RBAC](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide).

</details>

<details>
<summary><b>Betrieb, Wiederholungen und Nachweise</b></summary>

- Empfänger ist die `mail`-Eigenschaft des Entra-Benutzers. Fehlt sie oder ist der Benutzer gelöscht, wird ein Versandfehler protokolliert – kein Ersatzempfänger.
- Downloadlinks werden ausschließlich aus `WEBSITE_HOSTNAME` gebildet.
- Der Signer erledigt zuerst die Signierung, danach die zeitlich begrenzte E-Mail-Phase. Mailprobleme verzögern also keine Signaturen. Die E-Mail-Phase läuft auch ohne aktiviertes Zertifikat, nicht aber bei vollständig deaktiviertem Signer-Job. Der Signer muss dafür regulär per Zeitplan oder als koordinierter [Event-Worker](#1011-ereignisgesteuerte-worker-opt-in) eingerichtet sein.
- Nur Abschlüsse **nach** der Aktivierung werden benachrichtigt; nichts wird nachgesendet.
- Bestätigte Ablehnungen (z. B. HTTP 4xx, SMTP 4xx/5xx, fehlendes Token) werden höchstens fünfmal wiederholt (nach `Retry-After` bzw. zehn Minuten).
- Bei unklarem Ausgang (Timeout, Verbindungsabbruch, HTTP 5xx) wird **nicht** automatisch wiederholt, um Doppelversand zu vermeiden. Klärung über Exchange Message Trace und die Belege unter `decisions/email-notifications/<Check-in-ID>/`; Testaufträge unter `decisions/email-tests/<Test-ID>/`. Belege nicht löschen.
- Testaufträge verfallen nach 15 Minuten, wenn der Versand nicht begonnen hat.
- Graph-HTTP **202** bedeutet „angenommen“, nicht „zugestellt“. Siehe [Microsoft Graph: sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0).

</details>

### 10.7 Audit-Daten per WORM schützen

Der Audit-Trail wird dauerhaft gespeichert, ist ohne WORM-Richtlinie aber **nicht revisionsgesichert**. Im Tab **Allgemein** lässt sich der Container `audit` einmalig mit einer **gesperrten, unveränderlichen Aufbewahrungsrichtlinie** schützen:

1. Azure-Status prüfen; bei **Nicht bestaetigt** zuerst **Azure-WORM-Status neu laden**.
2. Aufbewahrungsdauer in Tagen eingeben (**1 bis 146.000**; es gibt bewusst keine Vorgabe – legen Sie die Frist vorab organisatorisch fest).
3. **WORM** eingeben, **Audit-WORM einmalig aktivieren** wählen und Dauer sowie Unwiderruflichkeit bestätigen.
4. Erst der Status **dauerhaft gesperrt** bestätigt den Erfolg.

> [!CAUTION]
> **Unwiderruflich:** Eine gesperrte Richtlinie kann auch von Administratoren nicht entfernt oder verkürzt werden. Der Schutz gilt für jeden Audit-Datensatz ab dessen **Erstellungszeitpunkt** – ältere Daten können ihre Frist daher bereits erreicht haben.

[![Audit-WORM und Kostenanalyse-Link](docs/images/configuration-general-en.png)](docs/images/configuration-general-en.png)

<details>
<summary><b>Weitere Hinweise zu WORM und Kostenanalyse</b></summary>

- Andere Container und die Signierung werden nicht verändert. Die Anwendung löscht Audit-Daten nie automatisch und kann weiterhin neue Audit-Dateien schreiben.
- Eine vorhandene, ungesperrte Richtlinie kann nur mit ihrer bestehenden Dauer gesperrt werden.
- Neustarts, Updates und erneute Installationen behalten den WORM-Status; er wird nie automatisch aktiviert.
- Die Web-Identität benötigt eine auf den Audit-Container beschränkte Verwaltungsrolle. Bei bestehenden Installationen erfordert das eine gesonderte Infrastruktur-/Rollenaktualisierung.
- Bei unklarem Fehler den Status neu laden und nicht von einer Rücknahme ausgehen.
- Die 30 Tage im Screenshot sind nur ein synthetisches Beispiel.
- Details: [Unveränderlicher Blobspeicher](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview).
- **Kostenanalyse im Azure-Portal oeffnen** öffnet die Kostenanalyse genau dieser Resource Group (abhängig von Ihren Azure-Berechtigungen).

</details>

### 10.8 Branding anpassen

Standardmäßig zeigt die Anwendung einen weißen Hintergrund und das mitgelieferte Yeti-Icon. Eigene Bilder lassen sich bei der Installation (`-BackgroundImagePath`, `-LogoIconPath`) oder **nachträglich ohne Neuinstallation** setzen:

```powershell
az login
. .\scripts\Azure-ResourceNames.ps1
. .\scripts\Codesigning-Branding.ps1
$subscription = "<Subscription-GUID>"
$rg = "RG-Codesigning"
$group = az group show -n $rg --subscription $subscription -o json | ConvertFrom-Json -AsHashtable
if ($LASTEXITCODE -ne 0) { throw "Resource Group konnte nicht gelesen werden." }
$suffix = $group.tags.CodeSigningOwner -replace '^codesigning-', ''
$base = if ($group.tags.ContainsKey('CodeSigningBaseName')) { $group.tags.CodeSigningBaseName } else { '' }
$names = Get-AzureResourceNames -Suffix $suffix -BaseName $base
Set-CodesigningBranding -SubscriptionId $subscription -WebAppName $names.App `
  -BackgroundImagePath "C:\Branding\neuer-hintergrund.jpg" `
  -LogoIconPath "C:\Branding\neues-logo.png"
```

- Ein Parameter genügt; das andere Bild bleibt unverändert. `-WhatIf` prüft ohne Upload.
- Unterstützt: **PNG, JPEG, WebP bis je 5 MiB** (keine SVG, HTML oder URLs).
- Benötigt Verwaltungsrechte für die Web-App inkl. Kudu-/Publishing-Zugriff (ohne Publishing-Kennwörter).
- Die Bilder liegen in `/home/data/codesigning-branding` und bleiben bei Updates und Neustarts erhalten. Danach die Seite neu laden.

### 10.9 Scanner aktuell halten

Im Tab **Analyse** zeigen **PSScriptAnalyzer, Semgrep und Gitleaks** jeweils ihre bestätigte installierte Version.

1. **Auf Updates prüfen** wählen – angezeigt wird die neueste stabile Herstellerversion.
2. Ist sie neuer, erscheint **Aktualisieren**. Der Bestätigungsdialog weist auf Azure-Build- und Speicherkosten hin.
3. Die Anwendung baut ein separates Image, prüft alle drei Scanner als unprivilegierter Benutzer und aktiviert es erst nach erfolgreichem Build. Die neue Version gilt erst nach einer erfolgreichen Ausführung des neuen Workers als bestätigt.

Gut zu wissen:

- Bereits eingereichte Dateien und bestehende Berichte behalten ihre ursprünglichen Scanner-Versionen; alte Scanner bleiben im Image erhalten.
- Während der Aktivierung können neue Check-ins kurz mit einer verständlichen Fehlermeldung gesperrt sein.
- Der Vorgang wird auditiert und nach einem Neustart der Web-App fortgesetzt. **Installierte Versionen und Update-Status neu laden** aktualisiert nur Status und Fortschritt – nach neuen Versionen sucht **Auf Updates prüfen**.
- Ein unbestätigter Build-Start wird nicht automatisch wiederholt. Bei unklarem Status zuerst Build und Worker im Azure-Portal prüfen; danach **Vorgang nach Azure-Prüfung freigeben** (nur möglich, wenn das bisherige Image unverändert bestätigt ist).

> [!IMPORTANT]
> - Bei bestehenden Installationen zuerst **Signer, Web und Analyse-Worker gemeinsam** mit dem aktuellen Installationspaket aktualisieren ([Update](#12-update)).
> - Scanner-Updates und reguläre Installations-/Anwendungsupdates **nie parallel** starten. Aktive oder zur Wiederherstellung benötigte Scanner-Images nicht löschen.

<details>
<summary><b>Einmalig: Berechtigung für Scanner-Updates erteilen</b></summary>

Die Versionsprüfung braucht keine zusätzlichen Rechte. **Aktualisieren** bleibt aber gesperrt, bis ein Administrator die Vorlage [infra/scanner-updates.bicep](infra/scanner-updates.bicep) bewusst ausführt – sie wird **nicht automatisch** installiert.

Die Vorlage legt zwei benutzerdefinierte Rollen an und weist sie der Systemidentität der Web-App zu: Build-Rechte ausschließlich auf der eigenen Registry und Lese-/Schreibrechte ausschließlich auf dem Analyse-Job. Es gibt keine Contributor-Rolle auf der Resource Group und keine zusätzlichen Signer-Rechte. Eine Build-Berechtigung könnte grundsätzlich beliebige Images in dieser Registry erzeugen; die Anwendung beschränkt sich auf feste Scanner-Builds.

Platzhalter durch Ihre Ressourcennamen ersetzen und aus dem entpackten Installationspaket ausführen:

```powershell
az deployment group create `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\scanner-updates.bicep" `
  --parameters appName="<Web-App>" registryName="<Registry>" analysisJobName="<Analyse-Job>"
```

Nach der RBAC-Propagation den Scanner-Status neu laden. Fehlende oder unbestätigte Rechte schalten Updates nicht frei. Die Vorlage gewährt kein Startrecht für den Signatur-Job und ändert keine anderen Einstellungen.

</details>

### 10.10 Betriebsprotokoll einrichten (optional)

Der Tab **Betriebsprotokoll** zeigt technische Ereignisse von Web, Analyse, Signaturdienst und Scanner-Updates – ideal für die Fehlersuche. Er ist schreibgeschützt und ersetzt **weder das Audit noch einen Zustellnachweis**.

| Filter | Möglichkeiten |
| --- | --- |
| Zeitraum | bis zu sieben Tage |
| Komponente, Schweregrad | Auswahl wirkt sofort |
| GUID | Vorgangs-/Einreichung-GUID, Lauf-ID oder E-Mail-Request-ID |

Angezeigt werden die neuesten 200 Ereignisse, sortiert nach Ereigniszeit. **Protokoll aktualisieren** lädt neue Einträge; neue Logs erscheinen mit einigen Minuten Verzögerung.

**Was protokolliert wird:** Check-in, Analyseauftrag, Scanner- und KI-Schritte mit Dauer und Befundanzahl, Entscheidungen sowie jeder Signaturschritt (Zertifikatsauswahl, Prüfung, Signatur, Verifikation, Abschlussaudit). Die **Vorgangs-GUID** verbindet alle Komponenten eines Check-ins; jeder Worker-Lauf hat zusätzlich eine **Lauf-ID**. E-Mail-Ereignisse nennen eine **Request-ID** für den Abgleich mit Exchange/SMTP. Quelltexte, Dateinamen, E-Mail-Adressen, Tokens und rohe Fehlermeldungen werden **nicht** protokolliert.

<details>
<summary><b>Einrichtung (Log Analytics)</b></summary>

Voraussetzung: Web, Signer und Analyse-Worker sind gemeinsam auf dem aktuellen Stand. Die Vorlage [infra/operational-logging.bicep](infra/operational-logging.bicep) legt einen eigenen Log-Analytics-Workspace an (Pay-as-you-go, 30 Tage Aufbewahrung) und leitet die Logs von Web-App und Container-Apps-Umgebung dorthin.

> [!NOTE]
> Datenaufnahme und Aufbewahrung verursachen **laufende Azure-Kosten ohne festen Deckel**. Die Einrichtung braucht deshalb eine gesonderte Kostenfreigabe.

```powershell
# 1. Plan prüfen
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\operational-logging.bicep" `
  --parameters owner="<CodeSigningOwner>" workspaceName="<Workspace>" appName="<Web-App>" environmentName="<Container-Apps-Environment>"

# 2. Bereitstellen
$deployment = az deployment group create `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\operational-logging.bicep" `
  --parameters owner="<CodeSigningOwner>" workspaceName="<Workspace>" appName="<Web-App>" environmentName="<Container-Apps-Environment>" `
  --output json | ConvertFrom-Json

# 3. Workspace in der Web-App hinterlegen
az webapp config appsettings set `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" --name "<Web-App>" `
  --settings "AZURE_LOG_ANALYTICS_WORKSPACE_ID=$($deployment.properties.outputs.workspaceCustomerId.value)" --output none
```

- Die Web-Systemidentität erhält die Leserechte bei der Standardinstallation über ihre bestehende **Reader**-Rolle auf der Resource Group; die Vorlage vergibt keine neuen Rollen. Bei abweichenden Installationen nur die nötigen Workspace-Leserechte ergänzen (nicht mit der Login-Identität verwechseln).
- Die Container-Apps-Umgebung muss `appLogsConfiguration.destination: azure-monitor` verwenden (wie die mitgelieferte Vorlage).
- HTTP-/Authentifizierungslogs mit potenziell vertraulichen URLs werden nicht aktiviert. Die Ansicht führt keine freien KQL-Abfragen aus.
- Danach Web und Worker einmal starten, kurz warten und **Administration → Betriebsprotokoll** öffnen.

</details>

### 10.11 Ereignisgesteuerte Worker (opt-in)

Standardmäßig starten Analyse- und Signatur-Job **jede Minute**. Unter **Administration → Allgemein → Worker-Startmodus** (englisch: *General → Worker start mode*) können Sie das Zeitintervall ändern oder beide gemeinsam auf **Azure Storage Queues / Container Apps Event Jobs** umstellen: Dann starten Worker nur, wenn tatsächlich Arbeit ansteht.

| | Zeitplan (Standard) | Ereignisgesteuert (opt-in) |
| --- | --- | --- |
| Start der Worker | alle **60 oder 120 Sekunden**, Standard 60 s | nur bei Aufträgen in der Queue (Prüfintervall 60 s) |
| Leerlauf | bis zu 86.400 geplante Starts je 30 Tage bei 60 s (zwei Jobs) | keine Starts |
| Einrichtung | Zeitplan mit 60 s automatisch; Änderungen über die Weboberfläche nach Rechtefreigabe | einmalige Rechtefreigabe, danach koordinierte Umstellung über die Weboberfläche |

Fixe Kosten (Web-App, Registry usw.) sinken dadurch nicht; die konkrete Ersparnis hängt von Auslastung und Consumption-Freimengen ab.

> [!IMPORTANT]
> Installation und normale Updates führen **keinen automatischen Betriebswechsel** aus und behalten vorhandene Trigger bei. Die Weboberfläche koordiniert die Umstellung erst nach ausdrücklichem Speichern. Queue-Nachrichten erteilen **keine** Signaturberechtigung – Hash, Analyse, Freigabe, Zertifikat und Audit werden weiterhin geprüft.

#### Bedienung über die Weboberfläche

Voraussetzungen: Web-App, Analyse und Signer sind gemeinsam auf dem aktuellen Stand ([Update](#12-update)); Administration und asynchrone Analyse sind aktiviert, die Web-App verwendet **Always On**. Die unten beschriebene einmalige Rechtefreigabe muss vorliegen.

1. **Administration → Allgemein → Worker-Startmodus** öffnen.
2. Einen der beiden Optionsbuttons auswählen:
   - **Zeitgesteuert** (englisch: *Scheduler*): Rechts daneben **60 Sekunden** oder **120 Sekunden** über die untereinander angeordneten Optionsbuttons auswählen. Azure-Zeitpläne unterstützen nur volle Minuten; 30 oder 90 Sekunden sind nicht möglich. Das gemeinsame Intervall gilt für beide aktivierten Worker; tatsächliche Startzeiten können durch Containerstart und laufende Aufträge abweichen.
   - **Ereignisgesteuert:** Die Intervallauswahl ist deaktiviert. Azure prüft die Queues alle **60 Sekunden**; es handelt sich nicht um einen sofortigen Push-Start.
   Die bestätigte Konfiguration ist beim Laden bereits ausgewählt, auch wenn Änderungen wegen fehlender Voraussetzungen gesperrt sind. Der kleine **i-Button** neben jeder Betriebsart öffnet eine Erklärung als Popup; **Schließen** oder **Esc** schließt es wieder.
3. **Speichern** wählen und den Dialog mit **Speichern und anwenden** bestätigen. Der Vorgang kann Azure-Kosten verursachen.
4. Die Fortschrittsanzeige bis zur Bestätigung der gespeicherten Azure-Konfiguration verfolgen. **Status neu laden** aktualisiert die Anzeige; der Vorgang läuft auch nach Schließen der Seite weiter und wird nach einem normalen Web-App-Neustart fortgesetzt.
5. Nach der ersten Aktivierung einen neuen Check-in, Freigabe und Ablehnung sowie einen E-Mail-Test einschließlich Audit prüfen. Auch leere Queues, Outbox-Wiederanlauf und gegebenenfalls einen Scanner-Prüflauf kontrollieren. Die Speicherbestätigung prüft die **Konfiguration**, nicht die tatsächliche Signaturverarbeitung oder E-Mail-Zustellung.

Beim Anwenden pausiert die Anwendung neue Schreibzugriffe und Worker-Starts, wartet auf laufende Webanfragen und Worker und richtet bei Bedarf die private Outbox, die festgelegten Queues und Datenzugriffsrechte ein. Anschließend werden Trigger und Worker-Konfiguration umgestellt und aus Azure zurück gelesen. **Laufende Worker werden nicht abgebrochen; ein Neustart der Web-App ist nicht erforderlich.** Images, Scanner-Versionen, Identitäten, Geheimnisreferenzen und übrige Einstellungen bleiben erhalten. Ein deaktivierter Signer bleibt deaktiviert.

Bei einer Fehlermeldung oder unklarem Azure-Ergebnis zunächst **Status neu laden** und Ursache bzw. Azure-Konfiguration prüfen; nicht blind erneut speichern. Ein blockierter Vorgang hält Schreibzugriffe weiter an. Nach der Prüfung setzt erneutes Speichern desselben Ziels den Vorgang fort; **Zeitgesteuert** kann als kontrollierter Rückweg gewählt werden. Scanner-Updates und Worker-Umstellungen können nicht gleichzeitig gestartet werden; auch externe Installations-/Anwendungsupdates nicht parallel ausführen.

**Zurück zum Zeitplan:** Wieder **Zeitgesteuert**, 60 oder 120 Sekunden und **Speichern** wählen. Das bereits aktivierte Outbox-/Queue-Protokoll bleibt dabei eingeschaltet; die Worker verarbeiten dieselben Aufträge nun im gewählten Zeitplan. Outbox, Queues und Belege nicht löschen und dafür keine Umgebungsvariablen manuell zurücksetzen.

**Scanner-Updates im Event-Modus** benötigen zusätzlich die separat freizugebende Option `enableEventVerification=true` in [infra/scanner-updates.bicep](infra/scanner-updates.bicep). Die Worker-Einstellung erteilt dieses Startrecht für den Analyse-Prüflauf nicht automatisch.

> [!WARNING]
> Die optionale Web-Verwaltung benötigt `Microsoft.App/jobs/write` auf **beiden** Jobs. Dieses Azure-Recht ist **nicht auf Trigger beschränkt**, sondern erlaubt Änderungen an ganzen Jobvorlagen. Eine kompromittierte Web-Identität könnte dadurch Code mit der privilegierten Signer-Identität ausführen. Die Freigabe schwächt daher die standardmäßige Verwaltungstrennung zum Signer und muss ausdrücklich genehmigt werden. Ohne diese Freigabe bleibt die unten beschriebene manuelle Alternative möglich.

<details>
<summary><b>Einmalige Rechtefreigabe für die Weboberfläche</b></summary>

[infra/worker-administration.bicep](infra/worker-administration.bicep) erteilt der Web-Identität die benötigten Verwaltungsrechte auf die beiden vorhandenen Jobs und die benötigten Container-/Queue-Ressourcen im vorhandenen Storage-Konto. Die delegierte Rollenvergabe ist auf drei Datenrollen und festgelegte Kombinationen der vorhandenen Web-/Analyse-/Signer-Identitäten beschränkt, gilt aber Storage-Konto-weit und nicht nur für die acht von der Anwendung vorgesehenen Rollenzuweisungen. Es werden weder Contributor/Owner noch Zugriff auf Storage-Schlüssel oder ein ausdrückliches Signer-Startrecht erteilt.

Mit einem Azure-Konto, das Rollen und Rollenzuweisungen anlegen darf, zuerst **What-if prüfen**, anschließend die Sicherheitsauswirkungen ausdrücklich freigeben:

```powershell
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\worker-administration.bicep" `
  --parameters appName="<Web-App>" storageName="<Storage>" `
    analysisJobName="<Analyse-Job>" signingJobName="<Signer-Job>" `
    analysisIdentityName="<Analyse-Identität>" signingIdentityName="<Signer-Identität>"
```

Nach Genehmigung denselben Befehl mit **`create` statt `what-if`** ausführen und die RBAC-Propagation abwarten. Die Vorlage legt nur Berechtigungen an; sie erstellt noch keine Outbox/Queues und ändert keine Trigger. Dies übernimmt erst **Speichern und anwenden** in der Weboberfläche. Fehlende Rechte werden als Fehler angezeigt oder sperren die Änderung; anschließend **Status neu laden** verwenden.

Diese Vorlage wird **nicht automatisch** durch Installation oder Update ausgeführt. Technische Details und Wiederherstellungshinweise stehen in [DEVELOPER.md](DEVELOPER.md#worker-settings-in-administration--general).

</details>

<details>
<summary><b>Wie es funktioniert</b></summary>

- Die Web-App legt vor jeder fachlichen Änderung einen dauerhaften Auftrag im privaten Container `worker-events` ab (Outbox) und veröffentlicht die Queue-Nachricht erst danach. Verlorene Nachrichten holt die Web-App (`Always On`) alle **fünf Minuten** nach.
- Queues: `code-analysis` (Analyse), `code-signing` (Signer) und `code-signing-poison` (Fehlerqueue). Nach fünf erfolglosen Versuchen landen technische Fehler in der Fehlerqueue und unter `worker-events/quarantine/`.
- Signer-Aufträge sind geleast; Duplikate lösen keine zweite Aktion aus. **Unklarer Mailversand wird nie blind wiederholt.**
- Beim ersten Einschalten werden vorhandene Aufträge übernommen. Die manuelle Aktivierung verwendet den Marker `worker-events/bootstrap/completed`, die Web-Umstellung einen vorgangsspezifischen Marker unter `worker-events/bootstrap/<Vorgangs-ID>/completed`. Beide bestätigen die Übernahme, nicht die Verarbeitung.
- Event-Regeln: `minExecutions: 0`, `maxExecutions: 1`, Polling-Intervall 60 s, `queueLength: '1'`, `queueLengthStrategy: 'visibleonly'`. KEDA fragt die Queue weiterhin ab – es ist kein reiner Push-Trigger.

</details>

<details>
<summary><b>Manuelle Alternative: Infrastruktur und Berechtigungen ohne Web-Verwaltungsrechte</b></summary>

[infra/worker-events.bicep](infra/worker-events.bicep) ergänzt im bestehenden Storage-Konto nur den Outbox-Container, die beiden Signer-Queues und eng begrenzte Datenrollen. Diese Alternative erteilt der Web-App keine Verwaltungsrechte auf die Jobvorlagen; Trigger und Konfiguration werden anschließend manuell umgestellt:

| Identität | Neue Berechtigungen |
| --- | --- |
| Web | Blob Data Contributor nur auf `worker-events`; Queue Data Message Sender nur auf `code-analysis` und `code-signing` |
| Analyse | Blob Data Contributor nur auf `worker-events`; Queue Data Message Sender nur auf `code-signing` |
| Signer | Blob Data Contributor nur auf `worker-events`; Queue Data Contributor nur auf `code-signing` und `code-signing-poison` |

Diese Vorlage erteilt weder Web noch Analyse Schreibrechte auf Signierentscheidungen, private Schlüssel oder ein Startrecht für den Signer. Erst What-if prüfen, dann nach ausdrücklicher Freigabe bereitstellen:

```powershell
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\worker-events.bicep" `
  --parameters storageName="<Storage>" appName="<Web-App>" `
    analysisIdentityName="<Analyse-Identität>" signingIdentityName="<Signer-Identität>"
```

</details>

<details>
<summary><b>Manuelle Alternative: Umstellung einer bestehenden Installation – Schritt für Schritt</b></summary>

Nur verwenden, wenn die Umstellung **nicht über die Weboberfläche** erfolgt. Die beiden Wege nicht parallel ausführen.

1. **Vorbereiten:** Neue Check-ins und Freigaben pausieren, laufende Ausführungen abschließen lassen. Alle drei Komponenten gemeinsam aktualisieren – noch **ohne** Trigger-Wechsel. Image-Digests, Scanner-Nachweise, Konfiguration, Identitäten und Rollenzuweisungen sichern.
2. **Infrastruktur:** Die freigegebene Outbox-/Queue-Infrastruktur bereitstellen und RBAC-Propagation abwarten. Web-App: `ANALYSIS_QUEUE=code-analysis` und `SIGNING_QUEUE=code-signing`; beide Worker: `SIGNING_QUEUE=code-signing`.
3. **Einschalten:** `WORKER_EVENT_TRIGGERS=true` zuerst in Web, dann in Analyse und Signer setzen; Zeitpläne vorerst behalten. Migrationsmarker und Outbox prüfen. Ein neuer Check-in, eine manuelle Freigabe **und** eine Ablehnung, die Freigabe-Benachrichtigung und ein E-Mail-Test müssen inklusive Audit funktionieren – sonst nicht fortfahren.
4. **Trigger umstellen:** Erst jetzt beide Jobs auf die Event-Regeln umstellen. Die Vorlagen [infra/analysis.bicep](infra/analysis.bicep) und [infra/signing.bicep](infra/signing.bicep) haben dafür den standardmäßig ausgeschalteten Parameter `eventDriven`. **Vorhandene Jobs nicht ungeprüft neu bereitstellen:** Ein geprüfter Konfigurations-Patch muss Images, Scanner-Versionen, Tags, Registry-/Key-Vault-Bindungen und alle übrigen Einstellungen erhalten.
5. **Scanner-Updates im Event-Modus:** zusätzlich `enableEventVerification=true` in [infra/scanner-updates.bicep](infra/scanner-updates.bicep) separat genehmigen. Das ergänzt die nur dem Analyse-Job zugewiesene Rolle um `Microsoft.App/jobs/start/action`; ohne dieses Recht bleiben Scanner-Updates gesperrt.
6. **Verifizieren:** leere Queue über mehrere Intervalle, Wiederanlauf nach einem simulierten Enqueue-Ausfall, reale Aufträge und einen Scanner-Prüflauf testen.

**Manueller Rückbau:** Bei einer ausschließlich manuellen Aktivierung ohne gespeicherte Web-Aktivierung zuerst beide Jobs wieder auf Zeitpläne stellen, dann `WORKER_EVENT_TRIGGERS=false` bei Analyse und Signer und zuletzt bei Web setzen. Erst danach ggf. ältere Software ausrollen. Wurde das Protokoll bereits über die Weboberfläche aktiviert, reicht die Umgebungsvariable nicht aus: Der gespeicherte Protokollstatus bleibt aktiv. Für einen normalen Moduswechsel dann die Weboberfläche verwenden; ein vollständiger Rückbau für ältere Software erfordert einen gesondert geprüften Migrationsplan. Outbox, Queues und Belege nicht löschen.

</details>

## 11. Signaturen prüfen

**PowerShell** – die Datei enthält eine Authenticode-Signatur. Die ausstellende CA muss auf dem Zielsystem vertrauenswürdig sein:

```powershell
Get-AuthenticodeSignature .\script.signed.ps1
Get-AuthenticodeSignature .\Example.signed.psm1
Get-AuthenticodeSignature .\Example.signed.psd1
```

**Testmodul:** [CodeSigningExample.psm1](examples/CodeSigningExample/CodeSigningExample.psm1) und sein [Manifest](examples/CodeSigningExample/CodeSigningExample.psd1) enthalten eine harmlose Begrüßungsfunktion. Beide Dateien einzeln zur Bewertung und Signierung einreichen. Zum Importieren der signierten Downloads beide Dateien gemeinsam unter ihren Originalnamen (`CodeSigningExample.psm1` und `CodeSigningExample.psd1`) ablegen; Umbenennen ändert die signierten Inhalte nicht.

Aus dem Repository-Stammverzeichnis das unsignierte Beispiel ausprobieren:

```powershell
Import-Module .\examples\CodeSigningExample\CodeSigningExample.psd1 -Force
Get-CodeSigningGreeting -Name 'Ada'
```

Erwartete Ausgabe: `Hello, Ada!`. Die lokalen Tests `test:pssa` und `test:signing` prüfen auch dieses Beispiel inklusive Import des signierten Moduls und Manipulationserkennung, mit einem kurzlebigen Testzertifikat ohne TSA oder Änderungen am Zertifikatsspeicher.

**Python, Java, JavaScript** – Originaldatei und Signaturdatei mit dem SHA-256-Fingerabdruck des Zertifikats prüfen. Den Fingerabdruck über einen vertrauenswürdigen Kanal vom Administrator beziehen – **nicht** aus der Signaturdatei übernehmen:

```powershell
node .\scripts\verify-detached.mjs .\tool.py .\tool.py.sig.json <ZERTIFIKAT-SHA256>
```

Exitcode `0` und `Signature valid …` bedeuten: Datei unverändert und vom angegebenen Zertifikat signiert (inkl. Zeitstempelangabe oder `No time stamp …`). Schon eine geänderte Zeilenendung macht die Signatur ungültig (`Invalid signature: file, signature or certificate do not match.`).

## 12. Update

Die Anwendungsversion behält das Format `<major>.<minor>.<YYYYMMDD><counter>`. Builds aus `main` haben keinen Zusatz (zum Beispiel `1.0.2026120401`); alle anderen Branches erhalten den Branch-Namen als Zusatz (`1.0.2026120401-dev` auf `dev`). Für Image-Tags ungeeignete Zeichen werden durch Bindestriche ersetzt, etwa `feature/ui` durch `feature-ui`. Die angezeigte Version, das Installationspaket und die Worker-Image-Tags verwenden diese Branch abhängige Version; die npm-Paketversion ist davon unabhängig.

Entwicklungen erfolgen auf `dev`. Änderungen gelangen ausschließlich über einen manuell zusammengefügten `dev` -> `main` Pull Request nach erfolgreichen CI- und Quellbranch-Prüfungen in die geschützte `main`. Direkte Pushes, Force-Pushes und das Löschen sind auch für Administratoren gesperrt. Eine zweite Person muss nicht zwingend genehmigen. Details zu lokalen Hooks, Build-Metadaten und Quellarchiven stehen in [DEVELOPER.md](DEVELOPER.md#versions-hook-and-installation-package).

Erfolgreiche CI-Builds auf `main` veröffentlichen ein [GitHub Release](https://github.com/Kili69/automated-codesigning/releases) mit dem Tag `v<Anwendungsversion>` und `automated-codesigning-<Anwendungsversion>-installation.zip`. Es enthält das vollständige, geprüfte Installationspaket einschließlich vorgebauter Webanwendung und Produktionsabhängigkeiten. Das automatisch von GitHub angebotene **Source code**-ZIP ist kein Installationspaket. Entwicklungs- und PR-Builds veröffentlichen keine stabilen Releases. Falls kein automatischer Lauf startet, `CI` manuell auf `main` ausführen; bestehende veröffentlichte Releases werden nicht überschrieben.

1. Das **Installations-ZIP-Asset** der gewünschten Release-Version herunterladen und in einen **neuen** Ordner entpacken (nicht über ein vorhandenes Paket).
2. Laufende Analysen abschließen lassen und während des Updates keine Dateien einreichen.
3. Im Ordner mit `package-manifest.json` ausführen:

```powershell
az login
$update = ".\scripts\Update-Azure.ps1"
& $update -WhatIf                                  # Plan anzeigen
& $update                                          # alle Komponenten aktualisieren
& $update -Components Web                          # nur die Webanwendung
& $update -ResourceGroupName "<RG-Name>"           # andere Resource Group als RG-Codesigning
```

So läuft das Update ab:

1. Werkzeuge, Anmeldung und Installation werden geprüft; das Paket wird gegen `package-manifest.json` verifiziert.
2. Nach Bestätigung (`UPDATE`, bzw. `-Approve` für unbeaufsichtigte Läufe) werden die Worker-Images in Azure gebaut und zusammen mit dem bereits fertigen Web-ZIP in fester Reihenfolge **Signer → Web → Analyse** ausgerollt. Lokal laufen weder npm noch Node.js, ein Build oder Quellcode-Tests.
3. Jede Stufe wird geprüft (Testlauf der Jobs, Bereitschaft der Webanwendung). Ereignisgesteuerte Jobs erhalten einen einmaligen Prüflauf mit unveränderter Vorlage, damit eine leere Queue die Prüfung nicht blockiert – dabei können wartende Aufträge regulär abgearbeitet werden. **Schlägt eine Prüfung fehl, wird das vorherige Image bzw. Paket automatisch wiederhergestellt**; bereits erfolgreich aktualisierte Stufen bleiben bestehen.

Infrastruktur, Identitäten, Rollen, Gruppen, Bilder, Einstellungen und Daten bleiben unverändert. Aktive Scanner-Versionen und ihre bisherigen Installationen werden übernommen; ein Update stuft Scanner nicht zurück. Trigger (Zeitplan oder Event) bleiben wie sie sind. Kein Update parallel zu einem [Scanner-Update](#109-scanner-aktuell-halten) starten. Der Analyse-Job erhält ein Laufzeitlimit von 3.600 Sekunden; für große Analysen bei der Verifikation `-JobTimeoutMinutes 60` verwenden.

Weitere Parameter: `-SubscriptionId`, `-ResourceGroupName`, `-JobTimeoutMinutes`, `-WebTimeoutMinutes`, `-BuildImagesOnly`. `-SkipTests` betrifft nur den direkten Aufruf aus dem Quell-Repository; im Paketmodus werden die Hash-Prüfungen immer ausgeführt.

## 13. Troubleshooting

### Schnelldiagnose

```powershell
$rg = "RG-Codesigning"; $app = "<Web-App-Name aus der Installationsausgabe>"
Invoke-RestMethod "https://$app.azurewebsites.net/readyz"
az containerapp job execution list -g $rg -n "<Analyse-Job-Name>" --query "[0:5].{name:name,status:properties.status,start:properties.startTime}" -o table
az containerapp job execution list -g $rg -n "<Signatur-Job-Name>" --query "[0:5].{name:name,status:properties.status,start:properties.startTime}" -o table
az webapp log tail -g $rg -n $app
```

`/readyz` liefert HTTP 200 mit `"status":"pilot_ready"`, wenn Anmeldung, Gruppenprüfung, Storage, Foundry, Administration und Freigabespeicher bereit sind. `checks.staticScanners` und `checks.signing` sind dort absichtlich `false`, weil diese Aufgaben in den Jobs laufen.

### Installation und Update

| Symptom | Ursache | Lösung |
| --- | --- | --- |
| Installer bricht mit Netzkonflikt ab | Adressbereich überschneidet sich mit einem VNet | anderen `-NetworkCidr` wählen |
| Installer findet kein Modell | Modell in der Region nicht verfügbar oder Quota fehlt | andere Region wählen oder Quota-Erhöhung beantragen |
| `ServiceModelDeprecating` in der ARM-Vorschau | Modellversion abgekündigt | aktuelle Version wählen (z. B. `gpt-4.1` `2025-04-14`) |
| `InternalSubscriptionIsOverQuotaForSku` für `Microsoft.Web/serverFarms` | keine App-Service-Quota (B1) in der Region | Quota beantragen (https://aka.ms/antquotahelp) oder andere Region mit `-Location` |
| „Installation package is outdated“ | Paket liegt neben einem Quell-Repository mit anderer Version | Release-ZIP separat neu entpacken; siehe [DEVELOPER.md](DEVELOPER.md#infrastructure-and-release-engineering) |
| „Installation package changed after packaging“ | Datei im Paket verändert oder fehlend | ZIP neu herunterladen und in neuen Ordner entpacken |
| `Update-Azure.ps1` stellt ein Image wieder her | neue Version hat die Startprüfung nicht bestanden | Job-Logs in Azure Monitor prüfen, Fehler beheben, erneut ausführen |

### Anmeldung und Berechtigungen

| Symptom | Ursache | Lösung |
| --- | --- | --- |
| Anmeldeschleife, HTTP 401.78 | Entra-App ohne ID-Token für den Hybrid-Flow | Installer erneut ausführen; `enableIdTokenIssuance=true` muss gesetzt sein |
| HTTP 403 nach Anmeldung | Benutzer in keiner berechtigten Gruppe | Gruppenmitgliedschaft prüfen; wirkt nach bis zu 30 s plus Graph-Verzögerung |
| Nach Neuinstallation sehen Benutzer keine Funktionen | noch keine Rollengruppen zugeordnet | Gruppen unter **Administration → Gruppen** zuordnen |
| HTTP 503 auf Seiten oder `/readyz` | Graph-, ARM-, Storage- oder Foundry-Prüfung fehlgeschlagen | `/readyz` prüfen; Graph-Berechtigungen, Reader-Rolle, Private Endpoints und Modelldeployment kontrollieren; nach Neustart einige Minuten warten |
| HTTP 409 in Administration oder Approval | zwischenzeitliche Änderung durch andere Person | **Gruppen neu laden** bzw. Check-in neu öffnen |

### Analyse

| Symptom | Ursache | Lösung |
| --- | --- | --- |
| Status bleibt „Noch nicht gestartet“ | Analyse nicht aktiviert oder Job läuft nicht | `ASYNC_POWERSHELL_ANALYSIS=true` prüfen; Ausführungen von `job-pssa-*` ansehen |
| „Analyse fehlgeschlagen“ bei KI-Analyse | Foundry nicht erreichbar, Zeitlimit oder ungültige Modellantwort | Fehlertext im Auditor-Bericht prüfen; kleine Skripte können per Warndialog freigegeben werden, große nicht |
| HTTP 429; großer Check-in fehlt bei den Freigaben | Anfrage- oder Token-Limit des Modells erreicht | Analyse-Worker aktualisieren; Modellkapazität unter **Administration → Analyse** erhöhen (Mehrkosten); Datei neu einreichen |
| HTTP 400 „KI-Limit: 24000 Zeichen“ beim Check-in | ältere Version mit Gesamtdatei-Limit | alle Komponenten aktualisieren |
| Nachrichten in `code-analysis-poison` | Auftrag fünfmal fehlgeschlagen | Fehlerdetails in der Nachricht; Ursache beheben, Datei neu einreichen |
| Status „Nicht bestätigt“ (`UNCERTAIN`) | Nachweise fehlen oder wurden verändert | Audit der GUID prüfen; nicht erneut hochladen, sondern Ursache klären |

### Signierung und Zertifikate

| Symptom | Ursache | Lösung |
| --- | --- | --- |
| „Signierung fehlgeschlagen“ | kein gültiges Zertifikat, Vault- oder Rechteproblem; deaktiviertes oder gelöschtes Zertifikat | Zertifikat in der Administration prüfen (aktiv, gültig, Code-Signing-EKU); Ausführungen von `job-signing-*` prüfen |
| „verknuepfte Zertifikat … ist abgelaufen“ | Zertifikat der Requestor-Gruppe abgelaufen | neues Zertifikat bereitstellen, der Gruppe zuordnen, Datei neu einreichen |
| „unterschiedlichen Zertifikaten verknuepft“ | Benutzer in mehreren Requestor-Gruppen mit verschiedenen Zertifikaten | Zuordnung vereinheitlichen oder Mitgliedschaft bereinigen |
| Zertifikatsimport meldet HTTP 503 | Vault, OpenSSL, Sperre oder Audit fehlgeschlagen | Zertifikatsliste neu laden – das Zertifikat kann bereits deaktiviert angelegt sein; nicht blind erneut importieren |
| „Zertifikatssperre … HTTP 409“ | Konflikt im Konfigurationsspeicher | Anwendung aktualisieren; Sperrdateien nicht manuell löschen |
| „Zeitstempelserver nicht gespeichert“ | URL falsch, Server nicht erreichbar oder kein RFC-3161-Dienst | URL prüfen (meist `http://…`) |
| Warnung „Zeitstempel fehlgeschlagen“ | Signatur-Job erreicht den Zeitstempelserver nicht | Datei ist ohne Zeitstempel signiert; ausgehenden Zugriff prüfen, ggf. neu einreichen |
| Änderung der automatischen Signierung meldet HTTP 503 | Konflikt beim Initialisierungsmarker im Konfigurationsspeicher | Web-App aktualisieren |
| Download bleibt inaktiv | Signierung nicht abgeschlossen oder fremde Einreichung | Status abwarten; nur der Einreicher darf herunterladen |
| `verify-detached.mjs` meldet ungültige Signatur | Datei verändert (z. B. Zeilenenden) oder falscher Fingerabdruck | Originaldatei unverändert herunterladen; Fingerabdruck beim Administrator bestätigen |

### Betrieb und Wartung

| Symptom | Ursache | Lösung |
| --- | --- | --- |
| **Aktualisieren** bei Scannern fehlt oder ist gesperrt | Scanner-Update-Berechtigungen nicht erteilt oder noch nicht propagiert | [Berechtigung erteilen](#109-scanner-aktuell-halten), danach Status neu laden |
| Scanner-Update fehlgeschlagen oder unklar | Build oder Prüflauf nicht bestätigt | Vorgangs-ID aus der Meldung im **Betriebsprotokoll** suchen und den ACR-Build per Build-ID zuordnen; Build und Worker im Azure-Portal prüfen |
| Neue Check-ins kurzzeitig gesperrt | Scanner-Image wird gerade aktiviert | Aktivierung abwarten |
| Betriebsprotokoll meldet fehlende Einrichtung | Kein Log-Analytics-Workspace hinterlegt | [10.10](#1010-betriebsprotokoll-einrichten-optional) einrichten |
| Betriebsprotokoll leer trotz Aktivität | Weiterleitungsverzögerung in Azure | Einige Minuten warten, **Protokoll aktualisieren** |
| E-Mail-Ausgang unklar | Transport hat nicht eindeutig geantwortet; kein blinder Neuversand | Request-ID aus dem Betriebsprotokoll im Exchange-/SMTP-Trace prüfen |
| Aufträge in `code-signing-poison` (Event-Modus) | Fünf fehlgeschlagene Verarbeitungsversuche | Ursache klären (ggf. Mailserver-Trace), erst dann erneut einreihen |

## 14. Sicherheit und Grenzen

- Hochgeladener Code wird **nie ausgeführt**. Scanner und KI arbeiten rein statisch; die Bewertung ist **keine Sicherheitsgarantie** und ersetzt keine menschliche Prüfung.
- Storage und Key Vault sind nur privat erreichbar. Webanwendung und Foundry sind öffentlich erreichbar, aber vollständig durch Entra-Anmeldung geschützt.
- Private Schlüssel sind nicht exportierbar; Signaturen entstehen nur im Key Vault.
- MFA oder phishing-resistente Authentifizierung werden über Entra-Richtlinien (Conditional Access) erzwungen – die Anwendung aktiviert das nicht selbst.
- Audit-Daten sind dauerhaft, ohne gesperrte WORM-Richtlinie aber **nicht revisionsgesichert**.
- Ohne Zeitstempel ist eine Signatur nur bis zum Ablauf des Zertifikats prüfbar. Bei Python, Java und JavaScript prüft das Prüfskript den Bezug des Zeitstempels zur Signatur, nicht die Vertrauenskette der Zeitstempelstelle. Eine Sperrprüfung (CRL/OCSP) findet nicht statt.
- Signiert wird mit RSA (`RS256` bzw. Authenticode mit SHA-256) – das ist **nicht Quanten sicher**. Die Lösung ist auf einen späteren Wechsel zu Post-Quanten-Verfahren wie ML-DSA vorbereitet, sobald Azure Key Vault (und für PowerShell Windows Authenticode) dies unterstützt. Details: [DEVELOPER.md](DEVELOPER.md#rfc-3161-and-algorithm-agility).
- Ein Requestor kann auch Approver sein; das **Vier-Augen-Prinzip wird nicht technisch erzwungen** (siehe [Abschnitt 5](#5-wann-automatisch-signiert-wird--und-wann-ein-approval-nötig-ist)).
- Im optionalen Event-Modus erteilen Queue-Nachrichten keine Signaturberechtigung; jede Signierung wird weiterhin gegen Hash, Analyse, Freigabe, Zertifikat und Audit geprüft.
- Das optionale Betriebsprotokoll enthält keine Quelltexte, Dateinamen, Adressen oder Tokens und ersetzt weder das Audit noch einen Zustellnachweis. Eine angenommene E-Mail ist **kein Zustellnachweis**.
- Fehlgeschlagene Installationen werden nicht automatisch zurückgerollt.

## 15. Weiterführende Dokumentation

- [DEVELOPER.md](DEVELOPER.md) – Entwicklerhandbuch (Englisch): Architektur, Datenflüsse, Schnittstellen, Sicherheit, Betrieb und Tests
- [Code-Referenz](docs/CODE-MAP.md) – Aufgaben und Zusammenhänge aller Quellcode-, Skript-, Infrastruktur- und Testdateien (Englisch)
- [CHANGELOG.md](CHANGELOG.md) – Versionshistorie
