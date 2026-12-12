# Changelog

All notable changes to this project are documented in this file. This changelog is maintained in English and follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The npm package version follows [Semantic Versioning](https://semver.org/); the displayed application version uses the format `<major>.<minor>.<YYYYMMDD><counter>` (see [DEVELOPER.md](DEVELOPER.md#versions-hook-and-installation-package)).

## [Unreleased]

### Added

- Support individual PowerShell script modules (`.psm1`) and module manifests/data files (`.psd1`) throughout upload, extension-aware PSScriptAnalyzer checks, secret scanning, module-aware AI assessment and embedded Authenticode signing/downloads.
- Publish a complete, verified installation ZIP as a versioned GitHub Release after successful `main` CI, with manual recovery for missed runs and protection against overwriting existing releases.

## [1.0.0] – 2026-11-10

First stable release (application version `1.0.2026111003`), consolidating the previous pilot releases (versions `0.1.x`).

### Added

- **Check-in** for individual UTF-8 files (`.ps1`, `.py`, `.java`, `.js`, up to 1,000,000 bytes), including a description and department, persistent storage in private Azure Blob Storage and an audit GUID for each submission.
- **Requestor status page** with check-in selection, horizontal process status, security assessment and a collapsed audit trail; the status refreshes automatically.
- **Asynchronous analysis** in an isolated Container Apps Job: PSScriptAnalyzer 1.25.0 (PowerShell), Semgrep 1.184.0 with curated security rules (Python, Java, JavaScript), Gitleaks 8.30.1 (secrets) and an AI security assessment through Azure AI Foundry (prompt version `scanner-review-v5`, one correction attempt).
- **Security assessment** under the `security-rating-v2` policy with four risk levels; automatic approval only when no security risk is detected.
- **Three business roles:** Code-Signing Requestor (submit files), Approver (decide pending approvals only) and Auditor (read all check-ins and approvals). All three group lists can be managed in Administration; existing installations retain the previous approver group.
- **Approver page** with pending approval selection, a compact results overview (AI summary, approval status, approver, comment), collapsible scanner details and assessment history.
- **Timestamps (RFC 3161):** optional timestamp server in Administration (format validation and a test timestamp when saving). The URL is bound at check-in; PowerShell receives an Authenticode countersignature, while Python/Java/JavaScript receive a timestamp token in the `.sig.json` file. If timestamping fails, signing proceeds without a timestamp, the file remains available and a warning appears on the Check-in, Approver and Auditor pages and in the audit trail.
- **Signing certificate per Code-Signing Requestor group:** assigned in Administration; the certificate is bound to the submission at check-in and used by the signing service. Without an assignment, the valid certificate with the latest expiration date is used. An expired assigned certificate blocks check-in and approval with an error; ambiguous assignments reject the check-in. Certificate errors from the signing service are audited once rather than repeated every minute.
- **Approval after interrupted analysis:** manual approval after explicitly confirming a warning dialog; the confirmation is stored with the audited decision.
- **Signing service** as a separate job with non-exportable Key Vault keys: Authenticode (OpenAuthenticode 0.6.3) for PowerShell, a detached RS256 signature file (`<File>.sig.json`) for Python, Java and JavaScript, and the `scripts/verify-detached.mjs` verification script.
- **Cryptographic agility:** a central algorithm registry (`src/signing/algorithms.ts`) for key types, Key Vault signing, verification and Authenticode hashing, preparing for post-quantum signatures (ML-DSA). The verification script detects the algorithm from the signature file and explicitly reports unknown algorithms.
- **Auditor page** with selection of all check-ins, file search (filename or audit GUID) and a readable audit trail: steps in process order, grouped into collapsible phases with summaries, timestamps to the second, elapsed time since check-in began, the acting user or system service and the result; detailed read-only results follow below.
- **Administration** for Azure Owners/Contributors of the resource group: Entra group selectors for each role (Code-Signing Requestor, Approver, Auditor) with immediate, audited saving, plus code-signing certificate management (PFX import, CSR in Key Vault, CA response import).
- **Entra sign-in** through App Service Authentication with managed identity federation, group checks through Microsoft Graph and optional password less sign-in.
- **Installation script** `scripts/Install-Azure.ps1` and a new **update script** `scripts/Update-Azure.ps1` (Signer → Web → Analysis, verification and automatic rollback).
- **Installation package** `installationpackage/`: generated from the built application by the commit hook after successful tests (or with `npm run package`); installation and live updates run from this directory. The installation and update scripts validate manifest hashes and the version against the source code and run the source tests.
- Documentation: revised `README.md` with screenshots of the check-in and approval workflow, a new `DEVELOPER.md` and this changelog.

### Changed

- Increased the application major/minor version to `1.0` and the npm package version to `1.0.0`.
- Defaults for new installations: resource group `RG-Codesigning`, Germany region (`germanywestcentral`) and model SKU `DataZoneStandard` (processing within the EU data zone). Existing model deployments retain their SKU; `Update-Azure.ps1` also defaults to `RG-Codesigning`. The documentation uses `gpt-4.1` `2025-04-14` as its example model because `gpt-4o` is retired for new deployments.

### Fixed

- `Install-Azure.ps1` failed on Windows during Microsoft Graph queries because `az.cmd` interpreted `&` in query strings as a command separator. Query parameters are now passed as a JSON file through `--url-parameters`.

### Known limitations

- Audit data is persistent but not tamper-proof without a locked WORM policy.
- No signature revocation checking (CRL/OCSP); the detached-signature verification script does not validate the timestamp authority's trust chain.
- Signatures use RSA and are not quantum-safe; ML-DSA requires support in Azure Key Vault (and, for PowerShell, in Windows Authenticode).
- Analysis is static; it does not replace human review or penetration testing.

[Unreleased]: https://github.com/Kili69/automated-codesigning/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Kili69/automated-codesigning/releases/tag/v1.0.0
