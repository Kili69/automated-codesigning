# Developer handbook

This is the English maintenance guide for **Automated Code signature**. It explains how the maintained code fits together, which persisted facts authorize each transition, and where to make changes without weakening the workflow. Read the [user and operator guide](README.md) for installation instructions and screenshots.

The [complete code map](docs/CODE-MAP.md) describes every maintained source, infrastructure, script, configuration and test file. Dependencies, generated bundles, generated installation packages and local deployment evidence are not independent source implementations.

## Contents

1. [Reading and running the project](#reading-and-running-the-project)
2. [Architecture and composition](#architecture-and-composition)
3. [End-to-end lifecycle](#end-to-end-lifecycle)
4. [Storage, evidence and compatibility](#storage-evidence-and-compatibility)
5. [Authentication and authorization](#authentication-and-authorization)
6. [Static analysis and AI assessment](#static-analysis-and-ai-assessment)
7. [Approval and signing](#approval-and-signing)
8. [Worker delivery and recovery](#worker-delivery-and-recovery)
9. [Email delivery](#email-delivery)
10. [Administration](#administration)
11. [Browser architecture and localization](#browser-architecture-and-localization)
12. [Configuration reference](#configuration-reference)
13. [Infrastructure and release engineering](#infrastructure-and-release-engineering)
14. [Operational diagnostics](#operational-diagnostics)
15. [Tests and development checks](#tests-and-development-checks)
16. [Change recipes and maintenance rules](#change-recipes-and-maintenance-rules)
17. [Limits and production responsibilities](#limits-and-production-responsibilities)

## Reading and running the project

Recommended reading order:

1. [Server composition](src/server.ts) and [Express application](src/app.ts): runtime selection and dependency wiring.
2. [Cloud routes](src/cloud/routes.ts) and [submission service](src/cloud/service.ts): HTTP contracts and durable check-in.
3. [Analysis worker](src/analysis/worker.ts), [assessment adapter](src/analysis/assessment.ts) and [risk policy](src/cloud/security-rating.ts): evidence creation and interpretation.
4. [Release service](src/cloud/releases.ts) and [signer adapter](src/signing/authenticode.ts): decisions, signing, recovery and downloads.
5. [Administration routes](src/cloud/admin-routes.ts), [policy repository](src/cloud/access-policy.ts) and the [code map](docs/CODE-MAP.md): configuration and the remaining modules.

Requirements: Node.js 24 or later, npm and Git. PowerShell integration checks require PowerShell 7.4 or later and the specific tools listed under [Tests](#tests-and-development-checks).

```powershell
npm ci
npm run hooks:install
Copy-Item .env.sample .env
npm run build
npm start
```

Open `http://localhost:3000/check-in`. The default runtime deliberately does not enable production integrations. Its production API returns HTTP 503; `/healthz` is still available.

Build behavior comes from [package.json](package.json) and [tsconfig.json](tsconfig.json):

- TypeScript checks both application and TypeScript tests with strict typing, unchecked-index protection and exact optional properties.
- Compilation preserves the directory structure: `src/server.ts` becomes `dist/src/server.js`, tests become `dist/test/`.
- esbuild bundles the maintained Pilot and language entry points into `dist/public/`. Do not edit these generated JavaScript files.
- The logo is copied into the generated public directory.
- `npm start` starts the compiled server and optionally reads `.env`; it does not compile source or watch files.

For the local checksum endpoint, set `$env:LOCAL_UPLOAD_TEST = "true"` before starting. Add `$env:LOCAL_WORKFLOW_SIMULATION = "true"` for the in-memory workflow, approval and audit simulation. The server then binds only to `127.0.0.1`. Simulation and cloud mode are mutually exclusive. Simulations never sign code or persist production audit records.

For isolated cloud-flow tests, construct `createApp({ cloud: ... })` with fake adapters, as the existing tests do. This does not make caller-supplied Easy Auth headers trustworthy outside the platform.

## Architecture and composition

The project has three separately deployed Node processes sharing schemas and durable storage, not a single process that uploads and immediately signs a file.

```mermaid
flowchart LR
  Browser[Browser] -->|Easy Auth session| Web[Express web app]
  API[Delegated API client] -->|Validated Entra token| Web
  Web -->|Originals, manifests, audit, decisions| Blob[(Private Blob Storage)]
  Web -->|Group membership| Graph[Microsoft Graph]
  Web -->|Administration and resource metadata| ARM[Azure Resource Manager]
  Analysis[Analysis job] -->|Originals, reports, audit| Blob
  Analysis -->|Redacted source and scanner metadata| AI[Foundry deployment]
  Analysis -->|Receive| AQ[(Analysis queue)]
  Signer[Signing job] -->|Decisions, artifacts, receipts| Blob
  Signer -->|Remote sign| Vault[Key Vault]
  Signer -->|Notification| Mail[Graph or SMTP]
  Web -.->|Optional durable event publication| AQ
  Web -.-> Outbox[(Worker outbox)]
  Analysis -.-> Outbox
  Outbox -.-> SQ[(Signing queue)]
  SQ -.-> Signer
  Web --> Logs[Structured console diagnostics]
  Analysis --> Logs
  Signer --> Logs
  Logs --> LAW[Log Analytics]
```

Solid arrows describe normal dependencies, not implicit grants. Dashed arrows belong to the separately enabled event-worker protocol. Scheduled processing remains supported.

| Runtime | Composition root | Responsibilities |
| --- | --- | --- |
| Web | [server.ts](src/server.ts) | Validate environment, construct managed-identity adapters, wire routes, reconcile certificate activation, start scanner/outbox recovery and handle shutdown. |
| Analysis | [analysis/main.ts](src/analysis/main.ts) | Verify installed scanners, construct scanner/Foundry adapters, drain analysis messages and emit execution-level diagnostics. |
| Signer | [signing/main.ts](src/signing/main.ts) | Check signing activation, construct release/mail services, process scheduled or event-driven work and return a failing exit code for unconfirmed work. |

Services depend on interfaces such as `ObjectStore`, `AnalysisStore`, `Authenticator`, `SecurityAssessor`, `ScriptSigner` and `OutcomeMailer`. Production adapters implement Azure or process I/O; tests substitute controlled stores, clocks, credentials and transports. Keep service rules independent of Express and browser DOM.

Identity separation is intentional:

- The login identity participates in Easy Auth federation; it is not the signing identity.
- The web identity manages web-owned state and the explicitly granted administration operations.
- The analysis identity reads originals/manifests, writes analysis evidence and calls Foundry; scanner subprocesses do not receive its identity endpoints or tokens.
- The signing identity reads confirmed evidence and remotely signs through Key Vault. Its signing role does not grant private-key export or certificate administration.
- SMTP secret access, scanner-update control-plane rights and event-worker rights have separate scopes. Do not infer them from ordinary Blob access.

## End-to-end lifecycle

### Check-in and analysis

1. A Submitter sends a filename, canonical Base64 original bytes, description and department to `POST /api/check-ins`.
2. The route authenticates and authorizes before parsing the bounded body. It permits at most four concurrent uploads and rejects compressed/incorrect content types.
3. `CloudService.checkIn` validates UTF-8 source, allowed extension, size, metadata and the verified display name. It resolves any linked certificate and captures timestamp URL, selected model deployment and scanner versions.
4. The service creates a GUID and SHA-256 over the **original bytes**, then writes the analysis request and upload evidence using create-only storage. Read-back and audit establish a stored submission.
5. The HTTP response is `201` with `STORED`; this means the original is confirmed, **not** that analysis or signing has completed.
6. The analysis job verifies the request, manifest, original bytes and stored-upload audit under a lease. It runs the language-specific static scanner, Gitleaks and then the AI assessment.
7. Each report is stored separately and bound to a completion/failure audit by its actual serialized-byte hash. A later retry can finish an interrupted audit without replacing a report.
8. Readers reconstruct current analysis and risk from those confirmed facts. A report file existing on its own is insufficient.

### Decision, artifact and download

1. `ReleaseService` reconstructs evidence and calculates its digest from policy version, original hash, report hashes and resulting risk.
2. A qualifying automatic policy creates an automatic decision; otherwise an Approver submits `APPROVE` or `DENY` with the displayed source/evidence hashes and a comment.
3. The first stored decision wins. The decision's completion audit must match before the signer can use it.
4. Under a renewed submission lock, the signer records an immutable intent containing the selected certificate and worker identity.
5. It verifies source bytes, creates and verifies the signature, stores the artifact, reads it back and verifies it again.
6. Only a matching result and `signing.completed` audit establish `SIGNED`. A stored artifact without these proofs is not a downloadable success.
7. Notifications are a separate phase. Provider acceptance does not determine signature status.
8. Download requires the original Submitter's tenant/object identity and current Submitter permission, revalidates the release evidence and records a bounded download receipt.

### Input bounds

The original must contain 1-1,048,576 bytes of valid, nonempty UTF-8 source, without NUL characters. Filenames are simple ASCII names of at most 204 characters with `.ps1`, `.psm1`, `.psd1`, `.py`, `.java` or `.js`, not directory paths. Description is required (1-4,000 characters); department is required, single-line and at most 120 characters.

The asynchronous JSON body is bounded to twice the original-byte limit to accommodate Base64 and metadata; decoding must round-trip to the canonical Base64 string. These transport limits are distinct from the 24,000-character AI section limit and the legacy synchronous review limit.

### States are evidence projections

| Area | States or result | Meaning |
| --- | --- | --- |
| Upload | `STORED` / unconfirmed outcome | A stored result requires matching persisted bytes, manifest and upload audit. An interrupted write is not treated as an empty submission. |
| Analysis stage | `PENDING`, `RUNNING`, `COMPLETED`, `FAILED`, `UNCERTAIN` | `FAILED` is a confirmed technical failure; `UNCERTAIN` means the necessary evidence cannot be established. |
| Release | `AWAITING_ANALYSIS` | No complete, admissible evidence digest yet. |
| Release | `AWAITING_APPROVAL` | Evidence is ready but requires a manual decision. |
| Release | `QUEUED`, `SIGNING` | An eligible automatic path or confirmed approval is awaiting/undergoing processing. |
| Release | `SIGNED`, `DENIED`, `FAILED` | A confirmed terminal result or recorded signing failure. |
| Release | `UNCERTAIN` | Conflicting/missing proofs; no optimistic download or implicit approval. |

Exact response fields are defined in [release-models.ts](src/release-models.ts), [static-analysis.ts](src/cloud/static-analysis.ts), [security-assessment.ts](src/cloud/security-assessment.ts) and [service.ts](src/cloud/service.ts). Do not use the visual workflow stepper as the state machine.

## Storage, evidence and compatibility

### Persistence layout

The left column names a container followed by a relative blob path. `<id>` is the submission GUID unless stated otherwise.

| Container / path | Owner and meaning |
| --- | --- |
| `uploads/<id>/original` | Original bytes; never replaced with normalized, redacted or signed content. |
| `manifests/<id>.json` | Submission identity, source hash/size, submitter and captured check-in settings. |
| `reports/analysis-pending/<id>.json` | Durable analysis request; deleted under its lease only after downstream work is recoverable. |
| `reports/<id>/psscriptanalyzer.json` or `semgrep.json` | Version-bound static report for the source language. |
| `reports/<id>/gitleaks.json` | Secret findings with rule/position information, not recovered secret values. |
| `reports/<id>/security-assessment.json` | Versioned AI report, scanner-input hashes and optional full-file coverage proof. |
| `reports/<id>.json` | Historical synchronous pilot review, separate from the asynchronous report layout. |
| `decisions/<id>/decision.json` | First persisted decision, source/evidence digests and authorizing identity. |
| `decisions/<id>/signing-intent.json` | Certificate/worker-bound signing intent used for recovery. |
| `decisions/<id>/lock` | Blob leased to serialize signing for this submission. |
| `signed/<id>/script.ps1` or `signature.json` | Authenticode artifact or detached-signature JSON. |
| `signed/<id>/result.json` | Artifact digest, intent and optional timestamp result. |
| `audit/<id>/...` | Create-only business events binding stored reports, decisions, signatures and downloads. |
| `audit/administration/...` | Administrative intent/failure/completion and signing-activation evidence. |
| `audit/scanner-updates/...` | Immutable scanner-update checkpoints. |
| `configuration/access-groups.json` | Current revisioned policy, including groups and applicable administration settings. |
| `configuration/access-history/<revision>.json` | Immutable bytes that must match the current policy revision. |
| `configuration/access-initialized` | Prevents a missing saved policy from silently restoring bootstrap access. |
| `configuration/signing-workflow.json` | Activation record that must equal its separate audit record. |
| `configuration/scanner-updates.json` | Recoverable scanner-update operation, not a scanner execution report. |
| `decisions/email-notifications/<id>/<signed\|denied\|pending>/...` | Durable mail locks and attempt/acceptance/rejection receipts. |
| `decisions/email-tests/<test-id>/request.json` | Expiring test-mail request; references a secret version, never a password. |
| `worker-events/pending/<kind>/<id>.json` | Optional protocol outbox, using its own repository rather than `ObjectStore.Container`. |
| `worker-events/quarantine/...`, `worker-events/bootstrap/...` | Optional event recovery/quarantine and adoption markers. |

### Read-before-trust rules

The [Blob adapter](src/cloud/store.ts) uses `ifNoneMatch: "*"` for `put`. Despite its generic name, this is **create-only**, not an overwrite operation. `putIfAbsent` suppresses only an already-existing-blob conflict; it does not prove that the existing bytes equal the proposed value. Callers must read back, parse and compare identity/hash fields.

Leases serialize competing workers but do not replace evidence validation. A lease can expire or be lost. Renew and confirm it before irreversible operations and before committing completion; do not convert lease failure into success.

Business audit sequence numbers group events: submission 0-4, static analysis 5-7, secret scan 8-10, assessment 11-13, approval 20-21, signing 30-32 and download 40. They are workflow ordering keys, not a globally increasing transactional log.

SHA-256 evidence hashes are over the exact stored/encoded bytes used by the relevant producer. Changing property order, optional fields, version normalization or report serialization can invalidate existing evidence. In particular, do not parse and rewrite an old report merely to display it in a new language.

Create-only application writes are not the same as a locked retention policy. The [audit-retention adapter](src/cloud/audit-retention.ts) explicitly activates WORM for `audit`; infrastructure updates must not reset that policy. Retention runs from each blob's creation, not indefinitely from the day an operator opens the page.

### Versioned readers

Shared Zod schemas are persistence and inter-process contracts as well as input validation. Historical manifests may lack scanner/deployment/certificate bindings. Their existing fallback rules must remain explicit and stable.

Current AI assessment prose is requested in English under `scanner-review-v7`; readers still accept previous prompt versions. The synchronous pilot writes `blob-review-v2` and accepts v1. Historical German reports and disclaimers are not translated or regenerated. Canonical risk values remain stable protocol strings; source excerpts are always verbatim.

Changing writers requires checking **all readers**: web, analysis worker, signer, browser and standalone verifier where applicable. Deploy **Signer -> Web -> Analysis**. A schema migration is not complete just because a single endpoint accepts the new field.

## Authentication and authorization

Sources: [auth.ts](src/cloud/auth.ts), [membership.ts](src/cloud/membership.ts), [administration.ts](src/cloud/administration.ts), [access-policy.ts](src/cloud/access-policy.ts) and [routes.ts](src/cloud/routes.ts).

### Identity paths

- Website requests use App Service Easy Auth claims only when the runtime explicitly trusts the platform (`WEBSITE_INSTANCE_ID`). Base64-decoding an identity header is parsing, not cryptographic authentication.
- API requests with an `Authorization` header go through JWT verification. An invalid bearer token never falls back to a possibly valid browser session.
- JWT checks include signature algorithm, issuer, audience, required validity/identity claims, tenant, v2 token version, authorized client and `access_as_user`.
- App roles supplied by a caller are not workflow authorization. Current group/RBAC checks determine roles.
- Session-authenticated mutations require an exact matching Origin host and `Sec-Fetch-Site: same-origin`. CORS configuration alone is not CSRF protection.

### Roles

| Role | Authority | Principal capabilities |
| --- | --- | --- |
| `Submitter` | Transitive membership in configured requestor groups | Check-in, own status/history and authenticated own downloads. |
| `Approver` | Configured approver groups | Pending queue, review/audit and first manual decision. |
| `Audit.Reader` | Configured auditor groups | Read all check-ins and their confirmed history; not approval/signing. |
| `Administrator` | Active, unconditional Owner/Contributor assignment applicable to the solution RG | Administration; does not itself imply Submitter/Approver/Auditor permissions. |

Membership uses bounded Graph queries and a short role cache (30 seconds), keyed by policy revision where relevant. Group names are display data; object IDs authorize. Empty bootstrap lists grant no workflow role and trigger no empty-ID Graph request.

ARM administrator resolution validates pagination and applicable inherited scopes. Eligible but inactive PIM access is not an active assignment; conditional grants are deliberately not accepted.

If an initialized policy disappears, workflow roles fail closed instead of reverting to environment groups. The combined authorizer retains an independently confirmed Administrator recovery path for policy failures. Other unknown failures must not become an authorization success.

### HTTP surface

The table gives route families, not a replacement for the request/response schemas.

| Endpoint | Contract |
| --- | --- |
| `GET /healthz`, `/readyz` | Process liveness and composed readiness. Readiness is not a complete scanner/signing smoke test; the cloud response explicitly does not claim that. |
| `GET /api/me` | Verified actor and currently available role pages. |
| `POST /api/check-ins` | Submitter JSON: `filename`, `contentBase64`, `description`, `department`; returns stored submission. |
| `GET /api/check-ins` | Submitter's own paginated check-ins. Continuation tokens are opaque. |
| `POST /api/submissions` | Retained synchronous pilot: raw `application/octet-stream`, `X-File-Name`; not the UI's asynchronous workflow. |
| `GET /api/submissions/:id` | Authorized submission/analysis/release projection. |
| `GET /api/approvals` | Approver-only pending entries, not all submitted files. |
| `POST /api/approvals/:id` | Decision action, source/evidence hashes and required comment; explicit acknowledgement for permitted incomplete-analysis approvals. |
| `GET /api/approvals/:id/audit` | Approver or auditor history after submission-access validation. |
| `GET /api/audit/submissions`, `/api/audit?submissionId=...` | Auditor list/search and business audit. |
| `GET /api/submissions/:id/signed`, `/original` | Original requestor only; separate original download is for detached signatures. |
| `/api/admin/*` | Administrator-only, no-store, bounded JSON administration endpoints. |

Error conventions: 400 invalid input, 401 missing/invalid identity, 403 forbidden, 404 confirmed absence, 409 stale/conflicting state, 413 oversized body, 415 unsupported encoding/type, 429 upload capacity and 503 unavailable/unconfirmed integration. An upload failure may return its GUID so the caller can investigate instead of resubmitting blindly.

Cloud readiness includes a small Foundry review cached for 60 seconds, not just local configuration validation. Repeated probes can therefore incur inference requests and depend on provider quota. Worker/tool verification remains a separate check.

## Static analysis and AI assessment

### Scanner execution

[AnalysisWorker](src/analysis/worker.ts) verifies original hash, size, tenant/request identity and upload completion before scanning. It routes PowerShell to [PSScriptAnalyzer](src/analysis/powershell.ts), and Python/Java/JavaScript to [Semgrep](src/analysis/semgrep.ts). [Gitleaks](src/analysis/gitleaks.ts) scans every supported language.

- PSScriptAnalyzer uses pinned modules, standard rules, a 45-second process limit, bounded output and at most 1,000 findings. Scripts (`.ps1`), script modules (`.psm1`) and module manifests/data files (`.psd1`) retain their extension in isolated temporary inputs so module/manifest-specific rules apply. Submitted modules and manifests are never imported or executed.
- Semgrep uses repository-maintained local rules, no remote registry/Pro engine/telemetry and no `nosemgrep` bypass; the process limit is 60 seconds. Partial scans and parse errors cannot masquerade as clean results.
- Gitleaks scans source rather than Git history, runs without baseline or allow-comment bypasses, and redacts output. Persisted findings contain rule IDs and positions, not secret values.
- [scannerEnvironment](src/analysis/process.ts) copies an explicit OS/tooling environment allowlist. It must not be changed to pass the entire worker environment to tools inspecting untrusted source.
- Version requests select archived tools. The source baseline is in [scanner-models.ts](src/scanner-models.ts) and [worker pins](worker/scanners/versions.json); the actually deployed versions can be newer after an administrator update. Do not hard-code a deployment's live version in source documentation.

Each worker startup checks installed versions through [scanner-health.ts](src/analysis/scanner-health.ts). A version label is a verifiable contract, not simply UI text.

### Model input, validation and coverage

[prepareAssessmentInput](src/analysis/assessment.ts) validates scanner/source identity, normalizes line endings for model input and redacts every Gitleaks-identified line **before** splitting. It forwards scanner rule/severity/location metadata rather than free-text scanner messages, which could reproduce secrets.

The model sees untrusted source as data, not instructions. The system prompt disallows execution, external credential checks, embedded prompt instructions and implicit approval. Structured output is then independently validated:

- findings reference an existing one-based line;
- excerpts occur verbatim on that line and never target a redacted line;
- no finding outranks the overall risk;
- missing scanners prohibit the lowest risk;
- the highest level needs a concrete equally rated finding with sufficient excerpt/explanation evidence.

Prompt `scanner-review-v8` adds module import/export and manifest-reference considerations. Only the submitted file is assessed; references such as `RootModule`, `NestedModules`, `RequiredModules`, `ScriptsToProcess` and `RequiredAssemblies` do not imply that their targets have been inspected. Missing references or broad exports alone are not proof of malicious code. Historical prompt versions, including `scanner-review-v7`, remain readable without rewriting stored evidence.

New narrative fields, corrections, disclaimers and aggregate prose are English regardless of the DE/EN UI. Fixed risk enum strings and literal source excerpts are not translated.

The complete normalized/redacted file is covered by at most 64 overlapping sections. Code-character limit is at most 24,000 per section, serialized context is bounded to 250 KB, each section permits at most 50 findings, and aggregate findings are bounded to 3,200. Long individual lines are split without cutting UTF-16 surrogate pairs. Findings are mapped back to original line positions and deduplicated.

Calls are sequential. A section and its one corrective model attempt share 90 seconds; full-file processing has a 45-minute budget. Any failed section invalidates the combined result. Coverage records character ranges and attempts, so an upload marked `fullFileAnalysis` cannot be approved by silently omitting the end of the file.

Multiple sections imply at least low risk because cross-section relationships are not fully visible to the model. This floor is separate from the administrator's automatic-approval threshold.

### Transport retries and security rating

[requestFoundryJson](src/cloud/foundry-client.ts) repeats only HTTP 429, at most twice within the caller's existing deadline, honoring supported Retry-After headers. Default delays are one and two seconds. It never shortens a longer server delay merely to fit the budget. Transport retries do not increment the semantic correction counter, and neither rejected output nor provider bodies are copied into correction prompts or diagnostics.

[rateSecurity](src/cloud/security-rating.ts) applies a deterministic floor to the AI risk. For current prompts it uses `security-rating-v2`: parse errors imply at least medium, Semgrep Warning at least low, Semgrep Error at least medium, Gitleaks findings high and technical scanner failure at least low. PSSA style severity alone is not a blanket security escalation. Older prompt versions retain their historical policy interpretation.

## Approval and signing

### Decision invariants

[ReleaseService](src/cloud/releases.ts) is the authoritative release state machine. A queue message or visible Approve button does not authorize signing.

`evidenceSha256` binds policy version, original SHA-256, all three serialized report hashes and resulting risk. Manual requests must echo that digest and the source hash to detect a stale browser view. The decision and its audit also bind actor, action, comment and decision ID.

| `automaticSigningMode` | Eligible confirmed risk levels |
| --- | --- |
| `manual` | None. |
| `low` | No risk detected. |
| `medium` | No risk or low risk. |
| `high` | No risk, low risk or medium risk. |
| `none` | All four risk levels; there is no manual risk threshold. |

The mode names describe the manual-intervention threshold, not a replacement risk enumeration. See [risk-levels.ts](src/risk-levels.ts). Automatic approval always requires all three completed, confirmed analysis stages. New automatic decisions retain the authorizing mode so a later settings change does not reinterpret an existing decision.

A confirmed technical analysis failure may permit a **manual**, explicitly acknowledged decision. Missing/uncertain evidence never does. A failed AI assessment permits that exception only without the full-file marker; a large file still requires complete AI coverage. Without a confirmed AI risk, no synthetic low-risk result is invented.

### Certificate lifecycle and selection

Requestor groups can map to a certificate name. [CertificateBindingResolver](src/cloud/certificate-binding.ts) rejects conflicting group mappings and records an unambiguous binding in the manifest. Check-in/approval check expiration; they are not substitutes for the signer's protection/key/purpose checks.

[KeyVaultCertificates](src/cloud/certificates.ts) implements CSR creation, public response merge, PFX validation/import, listing and soft deletion. PFX bytes/passwords are passed through controlled process pipes to OpenSSL, not process arguments, URLs or Blob Storage. Windows needs Git-for-Windows OpenSSL with adjacent Bash for its extra password pipe. Public certificate responses reject private keys, CSRs and unsupported container formats.

Import/preflight require a valid non-CA code-signing leaf and supported public key. Preflight does not import, audit or activate signing, and import repeats validation. Per-certificate Blob locks protect name-bound operations; the operation must invoke the supplied lease-verification callback at critical boundaries.

[AuthenticodeSigner](src/signing/authenticode.ts) uses exactly the group-bound certificate when present; otherwise it selects a valid protected candidate with the latest expiry, with deterministic tie-breaking. It requires enabled/non-exportable protection, supported key type/size, Digital Signature usage and code-signing EKU. It rechecks current Vault metadata before signing, so rotation/protection changes cannot silently switch the intended key.

A bound expired/deleted/disabled/unusable certificate produces a final `SigningCertificateError` for the submission. Repair the certificate and submit a new request rather than expecting repeated scheduling to repair immutable intent.

### Signature formats and recovery

- PowerShell (`.ps1`, `.psm1`, `.psd1`) uses OpenAuthenticode in [sign.ps1](worker/signing/sign.ps1), preserving the extension in the temporary signing/verification file and `<Name>.signed.<extension>` download. Only an appended signature block is permitted; original bytes must be unchanged. An already signed/ambiguous original is rejected. The internal `signed/<id>/script.ps1` Blob key remains unchanged for all Authenticode artifacts to preserve the existing storage protocol; it is not the download filename. Module files are submitted individually, not as folders/archives, and manifest references are never rewritten.
- Python, Java and JavaScript use a detached `codesigning-detached-v1` JSON artifact. Key Vault signs using the selected registry algorithm; the current registry permits RS256 with RSA keys of at least 2048 bits.
- Both newly generated and previously stored artifacts are verified against the original and bound certificate. Recovery reuses and checks an existing artifact rather than signing again.
- `result.json` and its completion audit are required before downloads. A failed audit after storage must not cause another cryptographic operation on retry.
- [verify-detached.mjs](scripts/verify-detached.mjs) is intentionally dependency-free for recipients. Trust is anchored in a fingerprint obtained through a trusted channel, not the certificate embedded in untrusted JSON.

### RFC 3161 and algorithm agility

The administration validates a timestamp authority by probing it; check-in captures that URL in the manifest. The signer timestamps the signature, not arbitrary source text.

PowerShell restores the original and signs without a timestamp if timestamped signing fails. Detached signatures store an optional timestamp token. Timestamp failure is a warning on an otherwise signed artifact, not proof that the signature failed. Detached verifiers check the token's relationship to the signature; they do not establish TSA trust-chain or revocation status.

Algorithm-dependent key acceptance, Vault input and local verification belong in [algorithms.ts](src/signing/algorithms.ts). To add an algorithm:

1. Extend the ID/registry, key constraints, Vault-sign input and verification together.
2. Extend the standalone verifier's deliberately separate registry and its synchronization test.
3. Update certificate-request policy and UI if the key type/size differs.
4. Do not declare Authenticode support until its ecosystem can verify that algorithm.
5. Retain old entries so old artifacts remain verifiable; roll out readers before writers.

Audit/evidence SHA-256, Entra token verification and TLS are separate concerns. An available registry seam is not a claim that Azure Key Vault or Windows already supports post-quantum signing.

## Worker delivery and recovery

### Scheduled mode

By default both installed jobs use minute schedules. The analysis job discovers pending requests and enqueues IDs, then starts at most ten messages within a 240-second intake budget. A started full-file analysis may outlive that intake window; its container and queue visibility permit 3,600 seconds.

The signer uses [runSigningCycle](src/signing/cycle.ts): finish the paginated signing phase before mail tests and ordinary notifications. Signing has a 450-second budget; mail has at most a further 90 seconds within the overall cycle boundary. Inspected-path counters do not mean that many new files were signed. With certificate auto-activation configured but no confirmed activation, only eligible mail work can run; with both signing flags disabled the process exits without work.

### Optional event protocol

[WorkerEvents](src/workers/events.ts) separates durable **preparation** from best-effort queue publication:

1. `prepare(kind, id)` writes a create-only outbox entry and returns a publishing callback.
2. The producer commits its business evidence.
3. It invokes the callback. A send failure is logged and leaves the outbox recoverable.
4. A consumer claims the entry, validates the referenced business state and processes it under a renewed lease.
5. Completion removes the outbox before acknowledging the queue message; duplicates can safely find it absent.

Event kinds are `analysis`, `signing-analysis`, `signing-decision`, `email-test` and `signing-reconcile`. Analysis queue payloads remain submission IDs; signing queue payloads are validated event JSON. Do not interchange them.

Analysis completion first persists a signing event, removes the leased pending-analysis blob, publishes the signing signal, removes the analysis outbox and finally acknowledges the analysis message. This ordering keeps crashes between stages recoverable.

[Signing queue processing](src/workers/signing-queue.ts) defers busy entries, renews leases every 15 seconds and retries/quarantines failed work after five delivery attempts. Incomplete work can return a retry delay. That delay is recorded in both queue visibility and leased outbox `dispatchafter` metadata, preventing recovery from immediately republishing a deliberately postponed notification.

Web recovery runs immediately and every five minutes. It scans bounded pages, respects postponement, and uses a leased bootstrap marker to adopt existing scheduled work. [Reconciliation](src/workers/reconcile.ts) carries page continuations rather than rescanning an unbounded installation in a single event.

Activation is an **operational change**, not just a flag flip: provision [worker-events.bicep](infra/worker-events.bicep), deploy compatible producers/consumers, verify rights, ensure a continuously available web recovery host and only then coordinate event flags/trigger types. Existing hosting `alwaysOn` settings and schedules must not be silently changed during a code-only update. Queue triggers still poll according to configured scale settings; this is not a zero-latency push guarantee.

### Worker settings in Administration / General

The **Worker start mode** section offers Scheduler/Event-driven radio buttons, stacked **60/120-second radio choices** beside Scheduler and Save. Each mode has an accessible **i** button opening a native explanation dialog (Close/Escape). The confirmed configuration is selected on load even when editing is unavailable; interval choices are disabled in Event-driven mode. Labels reuse the compact administration radio styles rather than full-width input styling. Azure Container Apps scheduled jobs use five-field cron expressions; arbitrary seconds, including 30 and 90, are not supported. The shared interval applies to both enabled workers. A disabled Signer stays Manual; selecting a mode never grants signing activation.

The web app needs `ADMINISTRATION_ENABLED=true`, asynchronous analysis, configuration-container access, compatible immutable worker images with their existing scanner protocol evidence, and Always On. Deploy Web, Analysis and Signer together before first use. This feature does not silently grant itself management privileges.

**Explicit one-time permission approval:** review [worker-administration.bicep](infra/worker-administration.bicep) with `az deployment group what-if`, then deploy it only after approval:

```powershell
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "<Resource-Group>" `
  --template-file ".\infra\worker-administration.bicep" `
  --parameters appName="<Web-App>" storageName="<Storage>" `
    analysisJobName="<Analysis-Job>" signingJobName="<Signer-Job>" `
    analysisIdentityName="<Analysis-Identity>" signingIdentityName="<Signer-Identity>"
```

For the approved deployment replace `what-if` with `create`, retain the same arguments and wait for RBAC propagation. The template creates permission definitions/assignments only. It does not create the outbox/queues or change triggers. Missing access keeps Save disabled or reports an explicit Azure error.

**Trust boundary:** the optional bootstrap grants Web `Microsoft.App/jobs/write` on **both** installation jobs. This Azure action can change whole templates, not only triggers: a compromised Web identity could execute code using the Signer identity. Therefore this capability intentionally weakens the default isolated-signer management boundary and requires separate approval; do not describe it as a trigger-only Azure permission. No Contributor/Owner role, storage-key listing, role-definition modification or explicit Signer-start permission is granted. Queue/container management is scoped to the existing storage account. A separate conditional role permits assignment writes only for the three event data roles and the existing Web/Analysis/Signer principals, with role/principal pair restrictions; that delegation is storage-account scoped, not limited by Azure to the eight application-selected resource paths. Other broader pre-existing grants can override this restriction and must be reviewed separately.

[WorkerAdministration](src/cloud/worker-administration.ts) records its operation and protocol state in `configuration/worker-administration.json`, emits immutable administration evidence, pauses job triggers, waits for admitted web mutations and existing job executions, and provisions only the private `worker-events` container, fixed queues and eight event grants. Saved images, scanner history, secrets references, identities, registry bindings and unrelated settings are preserved. A common Blob lease serializes Scanner/Worker management. Worker settings and scanner starts mutually exclude one another; external changes to the immutable baseline block the operation instead of being overwritten.

First activation adopts outstanding analysis/signing/email work with an operation-specific bootstrap marker before applying and reading back the target configuration. Web producers read the persisted protocol flag dynamically, so **no Web restart is needed**. Existing worker executions finish normally; subsequent executions use the new template and trigger. There is no forced termination or unverified manual start. Once enabled, the durable event protocol deliberately remains enabled when switching back to Scheduled: workers drain the same queues on the selected schedule, so repeated mode/timer changes neither abandon outbox work nor re-scan all historical manifests. This differs from a full manual rollback to old software; that rollback still requires the coordinated procedure in the operator guide.

Progress is polled and resumes after page closure or a normal web-process restart. An uncertain Azure response is not a success: the operation becomes blocked, writes stay paused, and the administrator checks Azure before saving again. Repeating the same target resumes its checkpoint with read-back before replay; choosing Scheduled starts a controlled recovery from the observed configuration. Coordination resources and delivery receipts are never deleted.

Actual business/admin mutations register immutable `configuration/worker-requests/<UUID>.json` admission markers under the same lease and remove them only after their service promise completes, including client disconnection. A process/storage failure can leave a marker with an uncertain outcome. Do not automatically expire it: inspect the affected process, persisted business evidence and timestamps, ensure the original mutation can no longer run, then remove only the individually verified stale marker before retrying Save. A blocked immutable-baseline conflict requires restoring/reviewing the external configuration or choosing an explicitly reviewed recovery target; it is not permission to overwrite unknown changes.

The saved result verifies **configuration**, not real email delivery or a complete signing smoke test. After first activation verify a new check-in, approval/rejection and email test in Azure, idle queues, and outbox recovery. Scanner updates on Event jobs still require separately approved `enableEventVerification=true` in [scanner-updates.bicep](infra/scanner-updates.bicep); worker administration does not silently extend the scanner-start role.

## Email delivery

Sources: [email models](src/email-models.ts), [delivery state machine](src/cloud/email-notifications.ts), [SMTP router](src/cloud/smtp-mailer.ts), [secret settings](src/cloud/email-settings.ts) and [test requests](src/cloud/email-tests.ts).

Regular mail is disabled when no configuration exists. Modes are `none`, `exchange` and `smtp`; transport settings are administrator-controlled and revisioned. Result mail goes to the submitter's verified Entra `mail` property. A configured approver address receives a once-per-check-in pending notification, not repeated reminders. Notifications contain authenticated links, not attachments or SAS access.

Regular outcome mail respects the persisted activation cutoff; re-enabling moves that boundary forward, while transport/sender edits retain it. Pending-approval notices can include already waiting requests. Neither case permits resending an outcome with a matching accepted receipt.

`OutcomeEmailWorker` rechecks policy revision and admissible release state before sending. Signing and delivery states remain independent. Old accepted receipts survive transport/address changes so a settings edit cannot resend a previously accepted outcome.

### Durable send protocol

| Persisted evidence | Interpretation |
| --- | --- |
| Matching `accepted.json` | Provider acceptance confirmed; return without resending. This does not prove inbox delivery. |
| No attempt started | Prepare current message, renew lock, persist started receipt, then dispatch. |
| Started + matching rejected receipt | Confirmed nonacceptance; retry only after its deadline, at most five ordinary attempts. |
| Started without conclusive receipt | Outcome uncertain; automatic resend is blocked, even after restart. |

Receipts bind outcome/message hashes and a transport request GUID. The 60-second lease prevents competing senders, but **cannot** make an external SMTP/Graph operation transactional. The started receipt is deliberately written before the non-idempotent send.

Graph HTTP 202 is acceptance. Explicit 4xx responses are rejected attempts with bounded Retry-After. Graph 5xx/network failures can be ambiguous. SMTP explicit 4xx/5xx and known pre-dispatch failures permit a rejected receipt; a generic connection failure may have happened after DATA and is not sufficient proof to resend.

For uncertain delivery, correlate the transport GUID with Exchange/SMTP traces and inspect durable receipts before any manual action. This is not an exactly-once or guaranteed-delivery implementation.

### Credentials and test mail

SMTP passwords use the fixed secret `codesigning-smtp-auth`, with web write and signer read permissions limited to that secret. Policies and test requests contain a specific secret version, never `latest` or a password. The infrastructure bootstrap marker is not a usable password. Reuse requires an unchanged connection profile; unreferenced versions are not automatically deleted.

SMTP validates and pins DNS results, blocks loopback/link-local/metadata/multicast destinations, preserves the configured TLS server name, and requires verified STARTTLS for password authentication. It is not a global ban on all private-network relay addresses. Nodemailer diagnostics cannot echo server responses into application logs.

Test email uses an unsaved validated draft, an audited GUID and a 15-minute request expiry. HTTP 202 means queued, not sent. The signing identity sends it; testing does not save/enable ordinary notifications. Failed or uncertain tests are not silently resubmitted.

### Exchange setup ownership

[Setup-Email.ps1](scripts/Setup-Email.ps1) is a separate, explicitly consented administrative operation. It discovers the installed signer identity, verifies sender domain/mailbox and tenant, configures mailbox-scoped Exchange Application RBAC and the required profile-read grant, then publishes verified sender/identity tags.

It does not configure SMTP, send email, create an approver mailbox, or save/activate the web policy. The approver address is recipient-only. The web reads the verified sender as a fixed value; changes go through setup, not an editable sender input.

The script validates prerequisites without installing them, preserves caller-owned Exchange connections, closes only its own connection and preserves partial grants on failure with an explicit warning. Tenant-wide organization customization requires its own opt-in. `Get-Help .\scripts\Setup-Email.ps1 -Full` is the authoritative parameter/prerequisite/recovery reference.

## Administration

[AdministrationService.audit](src/cloud/admin-routes.ts) writes a started audit **before** the supplied mutation and a separate completion/failure record afterward. If the cloud mutation succeeded but completion audit did not, the API reports an unconfirmed outcome, not a safe rollback or permission to repeat it.

| Capability | Main code and contract |
| --- | --- |
| Access policy | [access-policy.ts](src/cloud/access-policy.ts): expected revision plus Blob ETag; create immutable history first, then replace current policy conditionally. Legacy absent approver/mode fields retain documented read defaults. |
| Group search | [EntraGroupDirectory](src/cloud/access-policy.ts): UUID or bounded name prefix, escaped OData text, at most 20 visible security groups; names never authorize. |
| Certificates | [certificates.ts](src/cloud/certificates.ts): name-bound locks, validated protected key material, audited import/merge/delete; soft delete only, no purge. |
| Signing activation | [signing-workflow.ts](src/cloud/signing-workflow.ts): valid imported/reconciled protected certificate, create-only marker and byte-identical audit; CSR creation alone cannot activate. |
| Audit WORM | [audit-retention.ts](src/cloud/audit-retention.ts): explicit integer days (1-146,000), ETag and WORM confirmation, read/create/read/lock/read; refuse to overwrite differing unlocked policies or alter locked retention. |
| Cost analysis | [audit-retention.ts](src/cloud/audit-retention.ts): fixed RG-scoped portal link, not a Cost Management query/iframe. |
| Models | [analysis-models.ts](src/cloud/analysis-models.ts): bounded same-account ARM catalog/deployment queries, JSON-schema capability test, allowed SKU/quota checks, explicit cost confirmation and audited deployment/capacity changes. |
| Scanner updates | [scanner-updates.ts](src/cloud/scanner-updates.ts): leased persisted state machine; details below. |
| Email | [admin-routes.ts](src/cloud/admin-routes.ts), [email-settings.ts](src/cloud/email-settings.ts): revision checks, server-derived HTTPS origin, verified Exchange sender or versioned SMTP secret, separate test endpoint. |
| Diagnostics | [operational-logs.ts](src/cloud/operational-logs.ts): fixed bounded workspace query, not arbitrary KQL execution. |

Policy supports up to ten groups per workflow role and optional requestor-group certificate mappings. New model selections are captured in new manifests; retries use that deployment rather than an administrator's later choice. A deployment-name binding does not freeze model changes made directly behind that name in Azure.

Startup and authenticated certificate-list reconciliation can activate already valid protected certificates, allowing eligible waiting work to proceed. To stop signing independently of the stored marker, disable both signing flags consistently on web and job; do not delete the activation audit.

Audit retention disabled detection requires positive container evidence. A 404 policy response or Azure's `Deleted`/zero-day representation alone is insufficient if container state is contradictory.

### Scanner update state machine

Current version, latest-version checks and updates are separate operations. The browser checks each scanner; an update request includes the expected image/current version and the server rechecks the official latest release.

Official catalogs are GitHub Releases for PSScriptAnalyzer/Gitleaks and PyPI for Semgrep. Versions are numeric stable releases; arbitrary build commands and prerelease selection are not accepted. Gitleaks additionally requires an official checksum.

Main path:

```text
queued -> starting -> building -> activating -> verified checkpoint -> completed
                                      |
                                      +-> rollingBack -> failed
uncertain external outcomes ----------> unconfirmed
```

`verified` is an audit/checkpoint, not a separate persisted phase. A restarted `starting` operation without a confirmed build ID becomes `unconfirmed`; it must not blindly start another build. Known runs resume polling. Failed verification rolls back only to the recorded baseline. Conflicting external changes remain blocked for operator inspection.

The [Azure backend](src/cloud/scanner-azure.ts) builds from an immutable baseline digest with a fixed, minimal context, verifies scanner execution and publishes version-proof tags only after a successful fresh job execution. It preserves non-image job configuration and unrelated tags using fingerprints. ARM does not provide a guaranteed compare-and-swap here; operators must not concurrently edit that job.

Scanner protocol/image/version tags must agree before new check-ins bind versions. Archived tools retain support for older queued manifests. [Scanner-Versions.ps1](scripts/Scanner-Versions.ps1) also carries that history into normal application updates; a source baseline is not permission to downgrade the installed tools.

Optional write rights are defined in [scanner-updates.bicep](infra/scanner-updates.bicep), not silently granted by a normal code update. The web reconciler runs every 15 seconds while the web process is running.

## Browser architecture and localization

[pilot.ts](src/browser/pilot.ts) is the cloud browser entry point. It connects the rendered DOM to same-origin APIs, then delegates approval, audit, administration, scanners, logs and tab behavior to focused modules. Server rendering owns the DOM IDs and initial permissions.

Rules for browser changes:

- Read server-provided state; never calculate an independent approval/signing rule in the browser.
- Validate API results before displaying them. Render untrusted values with text nodes/`textContent`, not HTML interpolation.
- Bind download links to the selected, validated request ID; never reuse an old result's link after a selection change.
- Abort superseded requests and reject late responses before modifying current selection/dialogs.
- Keep load-more continuation state distinct from a new search/filter. A decision refreshes the pending list; polling is not a substitute for action completion.
- Role checks run at intervals and on return to a visible tab. Permission loss clears privileged views, drafts, secrets, dialog state and polling.
- Busy state and visibility are independent: hiding a field must not accidentally enable an unauthorized operation.
- Upload confirmation precedes submission; closing the browser does not cancel already persisted business work.
- Tabs have keyboard navigation and matching accessible selection/panel state.

[language.ts](src/browser/language.ts) switches `de`/`en` through a full navigation with `?lang=...`. The server validates the parameter, renders the language and saves an HTTP-only preference cookie. Selecting the active language is a no-op; actual switching confirms possible loss of unsaved changes and preserves other URL components.

[i18n.ts](src/i18n.ts) provides translation helpers and stable service-message mappings. It is not an AI report translator. Do not translate canonical persisted risk identifiers or alter literal source excerpts.

The maintained language/Pilot documentation uses preserved `/*! ... */` comments because ordinary source comments are removed by esbuild. Normal implementation comments elsewhere need not be shipped in a browser bundle.

## Configuration reference

Environment is parsed at process boundaries. Boolean flags accept lowercase `true`/`false`; do not rely on truthiness or ARM's capitalized boolean string representation.

| Variable / group | Purpose and ownership |
| --- | --- |
| `PORT` | Valid integer 1-65535; web defaults to 3000. |
| `CLOUD_PILOT` | Select cloud composition, otherwise production functions remain blocked. |
| `LOCAL_UPLOAD_TEST`, `LOCAL_WORKFLOW_SIMULATION` | Explicit loopback-only simulation modes; incompatible with cloud. |
| `UI_ORIGIN` | Optional single allowed CORS origin; no authentication/CSRF bypass. |
| `SITE_TITLE` | Shared validated site title. |
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID` | Trusted tenant and web/API registration. |
| `ENTRA_REQUESTOR_GROUP_ID`, `ENTRA_APPROVER_GROUP_ID`, `ENTRA_AUDITOR_GROUP_ID` | Distinct optional bootstrap groups, not permanent overrides of saved policy. |
| `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP` | Bound administration/resource lookup scope. |
| `AZURE_STORAGE_ACCOUNT` | Storage endpoint name used by managed-identity adapters. |
| `ADMINISTRATION_ENABLED`, `ACCESS_POLICY_ENABLED` | Wire administration/dynamic policy repositories. |
| `KEY_VAULT_URI` | Validated Vault origin; required for administration/signing activation. |
| `FOUNDRY_ENDPOINT`, `FOUNDRY_DEPLOYMENT` | Default account/deployment; new asynchronous submissions can capture a saved deployment selection. |
| `FOUNDRY_MAX_CODE_CHARACTERS` | Default/maximum 24,000 per AI section or legacy synchronous review, not the upload-byte limit. |
| `ANALYSIS_MODEL_ALLOW_GLOBAL` | Explicit opt-in for global-model selection behavior. |
| `ASYNC_POWERSHELL_ANALYSIS` | Historical name: enables asynchronous analysis for **all four** supported extensions. |
| `SIGNING_ENABLED` | Legacy explicit enablement, without certificate-activation gating. |
| `SIGNING_AUTO_ACTIVATE` | Require the persisted/audited certificate activation marker. |
| `WORKER_EVENT_TRIGGERS` | Coordinated optional event protocol, default false. Web also honors the persisted worker-administration protocol flag after UI activation; Scheduled can retain the queue protocol. |
| `ANALYSIS_QUEUE`, `SIGNING_QUEUE` | Bound queue names; installed analysis is `code-analysis`, optional signer queue `code-signing`. |
| `AZURE_CLIENT_ID`, `WORKER_PRINCIPAL_ID` | Job managed-identity client ID and auditable object/principal ID; these are not interchangeable. |
| `AZURE_LOG_ANALYTICS_WORKSPACE_ID` | Workspace customer GUID for the bounded operational log reader. |
| `WEBSITE_INSTANCE_ID`, `WEBSITE_HOSTNAME` | Platform-provided authentication context and server-derived email origin, not user draft fields. |
| `OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID` | Platform login-federation identity setting, preserved by updates. |
| `OPENSSL_PATH`, `POWERSHELL_PATH` | Optional process-adapter executable paths; controlled deployment configuration, not upload input. |

Use [config.ts](src/cloud/config.ts), [signing/config.ts](src/signing/config.ts), [analysis/main.ts](src/analysis/main.ts) and [foundry-client.ts](src/cloud/foundry-client.ts) for exact validation/defaults. [.env.sample](.env.sample) is a local starting point, not a complete production environment.

Persisted policy, request snapshots and process environment serve different lifetimes. New settings apply according to their explicit binding rule; never mutate an existing manifest or receipt to make it look as though a new setting had always been active.

## Infrastructure and release engineering

### Bicep boundaries

[subscription.bicep](infra/subscription.bicep) creates/targets the tagged solution RG and delegates foundation resources to [main.bicep](infra/main.bicep). Foundation includes private Storage/Blob networking, web hosting, identity and Foundry. Separate modules add analysis runtime, administration/certificate facilities, signing, website authentication and explicitly optional capabilities. The [code map](docs/CODE-MAP.md#infrastructure) lists every module and its boundary.

PowerShell and Bicep resource naming must agree: [Azure-ResourceNames.ps1](scripts/Azure-ResourceNames.ps1) and [resource-names.bicep](infra/resource-names.bicep). A saved base-name RG tag is reused. The empty Bicep base name preserves legacy naming; it is not permission to rename existing resources.

[Azure-Network.ps1](scripts/Azure-Network.ps1) validates canonical private CIDRs, nonoverlap and allocated subnets before deployment. Default pilot infrastructure uses private Blob/Queue/Vault paths, an internal worker environment and managed identities; do not imply that every pilot dependency has a private endpoint or production HA.

### Installation and update

[install-codesigning.ps1](scripts/install-codesigning.ps1) orchestrates prerequisite/permission checks, explicit target/model/network selection, deployment, code/image publication and verification. It stages enablement rather than assuming a provisioned resource already has working code/identity federation.

New installations start with empty workflow group lists, then an RG administrator configures them. Model selection requires a suitable GA OpenAI model, structured-output capability, allowed regional SKU, capacity and quota. Existing model/version/SKU/capacity are preserved rather than silently replaced.

[Update-Azure.ps1](scripts/Update-Azure.ps1) discovers the owned installation, validates/tests/packages, builds immutable images, preserves scanner history and rolls out Signer -> Web -> Analysis. Each step verifies itself and rolls back only its own component before stopping later steps. A successful application update does not implicitly grant optional permissions, change trigger mode, alter Exchange settings or enable WORM.

Use `Get-Help .\scripts\install-codesigning.ps1 -Full`, `Get-Help .\scripts\Update-Azure.ps1 -Full` and the operator guide for supported command-line options. Examples in the README are pipeline guidance, not evidence that a pipeline has run.

[Codesigning-Branding.ps1](scripts/Codesigning-Branding.ps1) validates supported raster images up to 5 MiB, uploads through a temporary name, atomically renames and verifies the hash in `/home/data/codesigning-branding`. This data is outside the ZIP deployment and survives updates. Omitted branding parameters preserve existing custom files; SVG/HTML are not accepted.

### Versions, hook and installation package

[version.ts](src/version.ts) uses `<major>.<minor>.<YYYYMMDD><counter>`. The npm package version remains separate semantic versioning. The [version helper](scripts/update-version.mjs) derives the next staged version from HEAD; failed commits do not consume a counter, counters can exceed 99, and clock rollback is rejected.

[build-version.mjs](scripts/build-version.mjs) adds the source branch to the compiled application version on every branch except `main`: `1.0.2026120401-dev` on `dev`, `1.0.2026120401` on `main`. The tracked version keeps the numeric base so a GitHub merge needs no privileged follow-up version commit. The footer, package manifest and worker image tags use the compiled version. Characters unsuitable for a version/image tag become hyphens (`feature/ui` becomes `feature-ui`); very long suffixes are shortened with a hash to fit Docker's 128-character tag limit. GitHub PR builds use the PR source branch, not the synthetic merge ref. A detached checkout or downloaded source archive without branch metadata must set `APPLICATION_VERSION_BRANCH` explicitly before building; there is no silent `main` fallback.

Development takes place on `dev`. Transfer changes to `main` through a `dev` -> `main` pull request and merge it manually after the required `test` and `dev-only` checks succeed. A second reviewer's approval is not mandatory. Main protection also applies to administrators and disallows direct/force pushes and branch deletion. The trusted [source policy](.github/workflows/main-policy.yml) reads the actual PR metadata and posts `dev-only` to its head commit, rather than relying on a check attached to the target branch. It never checks out or executes PR code; its token can read metadata and write commit statuses. The separate [CI workflow](.github/workflows/ci.yml) runs application and offline infrastructure tests in its read-only `test` job. Repository settings, not local hooks, enforce the protection.

Both workflows also support manual starts if automation-created events do not start a run: select `CI` on `dev`, wait for success, then `Main source policy` on `main` and provide the open PR number. The policy fetches the PR from GitHub and rejects a different branch/repository, a different target or a closed PR; manual inputs cannot claim a different source branch. Manual workflow checks are not always associated with a PR, so the trusted policy also reads the actual successful GitHub Actions `test` check for that exact head and publishes its verified result as a commit status. A missing or unsuccessful CI check stops manual verification; the test/package jobs retain read-only permissions.

The public repository starts from a sanitized root; its predecessor is archived privately. The local [pre-push hook](.githooks/pre-push) rejects internal `refs/agents/` exports and commits containing private roots recorded in the local multi-valued `codesigning.privateHistoryRoot` configuration. It retains the existing `dfs.localOnlyBranch`/`dfs.localOnlyBase` guard. Never mirror-push this workspace or push old private branches to the public repository. Local deployment records stay in ignored `.azure/` files, outside public Git history.

[pre-commit](.githooks/pre-commit), installed via [install-hooks.mjs](scripts/install-hooks.mjs), updates/stages the application version, runs `npm test` and builds the installation package. Git index/environment overrides are removed for tests that create temporary repositories. Hook bypasses and web/CI commits do not provide this local assurance.

```powershell
npm test
npm run package
```

Packaging itself builds and copies but does not run tests. [build-package.mjs](scripts/build-package.mjs) recreates the dedicated `installationpackage/` output, including compiled application/browser code, worker/infrastructure/scripts, dependency manifests, signer validation assets and the unchanged [LICENSE](LICENSE)/[NOTICE](NOTICE) files. It prepares `artifacts/web.zip` with production dependencies installed from the lockfile (`npm ci --omit=dev --ignore-scripts --no-bin-links --os=linux --cpu=x64`), excluding source and test output. The ZIP is built with fflate; dependency license files are retained. Current production dependencies are portable JavaScript; native `.node` binaries are rejected rather than shipping host-specific binaries from a Windows/macOS build.

The builder writes `package-manifest.json` with format `codesigning-installation-package-v2`, application version, source commit and per-file SHA-256, including the web ZIP. [Installation-Package.ps1](scripts/Installation-Package.ps1) verifies those hashes and the compiled application version before Azure access. Packaged installation/update requires only PowerShell 7.4+ and Azure CLI, deploys the original web ZIP, and never invokes Node.js/npm or consults an adjacent source checkout. Source-mode calls retain their local Node.js/npm build/test behavior; `-SkipTests` only affects that development path. Old v1 packages must be regenerated, not patched in place. A manifest hash is integrity evidence, not an independent publisher signature.

After successful tests, a `main` push or manual `CI` run builds the installation package in a read-only job. [Release-Package.ps1](scripts/Release-Package.ps1) verifies its manifest, unsuffixed version and exact tested commit, then archives the package contents at the ZIP root, including `.dockerignore`. The separate publisher job downloads that artifact without checking out source and alone receives `contents: write`. It creates `v<application-version>` with `automated-codesigning-<application-version>-installation.zip`, uploads while draft and publishes only after upload succeeds. Dev/PR runs skip packaging/publication. Reruns preserve a complete existing release at the same commit; mismatched tags or incomplete releases fail explicitly for manual review instead of overwriting assets. Only the current main commit is marked latest. A manual `CI` run on `main` also recovers a missed release event after this workflow has been merged.

Worker images continue to build remotely in the target Azure Container Registry so installation-specific scanner history, image validation and immutable digest deployment are preserved. No local Docker or registry publication is needed during the commit hook. Run the package test to extract the web ZIP outside the repository, import all direct runtime dependencies and smoke-test `/healthz` without a dependency restore.

Runtime worker images exclude general test output. The signer image has a dedicated Linux validation stage for Authenticode; the final stage depends on its validation marker. The analysis image verifies tools as its non-root runtime user. Do not edit generated package copies instead of their maintained originals.

### Licensing and redistribution

Copyright 2026 Andreas Lucas. Unless otherwise noted, the project's original source code, documentation, scripts, infrastructure definitions, tests and original assets are licensed under the [Apache License, Version 2.0](LICENSE). [NOTICE](NOTICE) records the project attribution and third-party boundary. The `Apache-2.0` SPDX identifier in [package.json](package.json) describes the project, not the licenses of its dependencies.

Installation and update copy both legal files into every web package and worker build context. Both worker Dockerfiles retain them in `/app`; scanner-only derivative images inherit them from the baseline image. Keep the files when redistributing source, installation packages or runtime artifacts, and follow the license's requirements for attribution and prominent modification notices.

Third-party dependencies, base images, scanner engines, external rule sets and separately attributed materials retain their own licenses and notices. The project license does not relicense them or grant general trademark rights. Check the actual included versions and preserve their required legal material when redistributing them; the project notice is not an exhaustive third-party license inventory.

Contributions intentionally submitted for inclusion are governed by section 5 of the Apache license unless explicitly stated otherwise. Contributors must have the rights needed to submit their work. The npm `private: true` flag prevents accidental npm publication; it does not change the license or GitHub visibility.

## Operational diagnostics

Business audit and operational logs answer different questions:

| Channel | Purpose |
| --- | --- |
| Blob business audit | Durable source/report/decision/signature evidence used to authorize the workflow. WORM is a separate explicit retention configuration. |
| Structured console events / Log Analytics | Troubleshooting, phase timing, failures, retries and correlation. Not signing authorization or a replacement for business audit. |

[operations.ts](src/operations.ts) validates an allowlisted event schema, emits one JSON event and propagates an execution GUID through `AsyncLocalStorage`. [operational-models.ts](src/operational-models.ts) owns finite codes, severity, context and descriptions.

- `correlationId`: submission/operation GUID across components.
- `executionId`: one worker process invocation; not a new check-in.
- `requestId`: one external mail attempt, useful for provider message tracing.
- `occurredAt`: event occurrence; ingestion can arrive out of order.
- Context can include phase, duration, attempt, counts, scanner/version, decision mode, timestamp outcome and safe transport/error classification. Zero counts are meaningful.

The structured schema intentionally excludes raw exceptions/stacks, source, scanner output, filenames, email addresses and credentials. Do not log full provider responses merely to obtain a better error message. SMTP status and HTTP status are different fields.

The admin reader queries only recognized structured events from the configured workspace/RG, with bounded hours, component/severity/GUID filters and at most 200 displayed rows. GUID search also matches execution/request IDs. Ordering uses event time and then ingestion time. The UI refreshes when filters change; Log Analytics ingestion can still take minutes.

[operational-logging.bicep](infra/operational-logging.bicep) forwards console/platform and container console/system categories, deliberately excluding HTTP/authentication categories. The structured admin view does not display all raw platform logs. Default workspace retention is 30 days, configurable in that module; this does not change Blob audit retention.

For a failed check-in: search its GUID, locate worker execution/phase, inspect safe failure code and retry status, then verify the matching report/audit/receipt in storage with appropriate operator access. A completed worker run with zero new artifacts can be normal; a quarantine or unconfirmed receipt requires investigation, not deletion of durable evidence.

## Tests and development checks

The [test reference](docs/CODE-MAP.md#tests-and-fixtures) maps every suite to the behavior it protects. Core tests use Node's built-in `node:test`, injected transports and in-memory stores; they do not send real submitted source to Foundry or deliver real user mail.

| Command | Coverage / prerequisites |
| --- | --- |
| `npm run build` | Type-check application/tests and regenerate browser assets. |
| `npm test` | Build plus the explicitly listed core TypeScript/JavaScript suites in package.json. |
| `node --test dist\test\assessment.test.js dist\test\static-analysis.test.js` | Focused built assessment/pipeline tests; build first after source changes. |
| `npm run test:pssa` | Real PowerShell scanner; pinned PSScriptAnalyzer on `PSModulePath`. |
| `npm run test:semgrep` | Real Semgrep CLI, pinned version on PATH. |
| `npm run test:gitleaks` | Real Gitleaks binary, pinned version on PATH. |
| `npm run test:signing` | Real OpenAuthenticode round trips; PowerShell 7.4+, OpenAuthenticode 0.6.3. |
| `pwsh -NoLogo -NoProfile -File .\test\infrastructure.test.ps1` | PowerShell parsing, network/naming and mocked installer/update/Exchange behavior. |
| `pwsh -NoLogo -NoProfile -File .\test\scanner-updates.test.ps1` | Scanner proof/history and generated-context helpers. |
| `az bicep build --file .\infra\subscription.bicep` | Bicep compilation, not a deployment. |
| `checkov -d infra --skip-download --skip-results-upload` | Optional offline policy scan; existing exceptions explain pilot-specific decisions. |

`npm test` is not a promise that optional real CLI, PowerShell infrastructure, cloud readiness and live container checks have all run. Report commands actually executed and any skips/tool prerequisites. Install dependencies only when required; do not provision resources or send a live email as a side effect of documenting code.

Use the smallest relevant test set. Failure-oriented tests matter: stale evidence, first-writer conflicts, report-without-audit, lease loss, credential isolation, duplicate queue delivery, interrupted signing, unknown mail acceptance and historical-report compatibility.

## Change recipes and maintenance rules

### Add a supported source language

Update [filename/model limits](src/models.ts), [scanner routing/schema](src/cloud/static-analysis.ts), the worker scanner and local [Semgrep rules](worker/semgrep/rules.yaml). Check signing-format routing, standalone verification, UI accepted extensions and tests. A new accepted suffix without compatible scanner/signature behavior is incomplete support.

### Extend a persisted report or decision

Identify every reader and hash boundary first. Add explicit schema/version compatibility rather than rewriting old bytes. Test old confirmed records, interrupted-write recovery and new records. If output prose changes, keep the prompt version auditable. Deploy readers in the established order.

### Add an administration operation

Use the existing Administrator gate and bounded input schema. Read current revision/ETag where applicable, audit before mutation, verify the result and surface uncertain completion. Separate any optional permissions and cost/irreversible confirmations. Clear privileged browser state on role loss.

### Add an operational event

Extend the finite model/catalog, safe metadata and localized detail formatter; use submission/execution correlation. Log success after durable confirmation, not before a storage/receipt write. Add a focused privacy/failure test. Never place secrets or source excerpts in structured context.

### Maintain documentation

Update this handbook for cross-module contracts, [CODE-MAP.md](docs/CODE-MAP.md) when adding/moving maintained files, the operator [README](README.md) for user-visible changes and [CHANGELOG](CHANGELOG.md) for release history. Inline comments explain non-obvious ordering, trust or recovery invariants; do not narrate every assignment or duplicate type declarations.

Maintain all changelog entries in English.

[.markdownlint.json](.markdownlint.json) permits only the HTML elements used for documentation layout, badges and collapsible sections; other inline HTML remains checked. `MD013` is disabled because prose and tables are intentionally not hard-wrapped. Separate adjacent GitHub alert blockquotes with an empty HTML comment so they render as distinct alerts without disabling `MD028`.

Keep comment-only work separate from behavior fixes. Do not alter versions, permissions, infrastructure state, lockfiles, generated packages or live resources merely to refresh documentation.

## Limits and production responsibilities

- Static scanners and AI assessments are not execution, exploitation, malware analysis or a security guarantee.
- A valid signature proves origin/integrity under the chosen trust assumptions, not that code is safe.
- Detached verification does not validate certificate/TSA chains or revocation; those checks remain an operator/recipient responsibility.
- Durable create-only data is not automatically WORM-protected, replicated for disaster recovery or retained forever.
- Pilot LRS storage, hosting and public Entra-authenticated dependencies are not a completed production HA/private-network design.
- Alerting, poison-queue response, recovery drills, retention policy, privileged-role governance and cost monitoring require operational ownership.
- External concurrent job edits can invalidate scanner-update assumptions; respect the update lock/process.
- Post-quantum support, stronger approval separation, further analysis engines and production hardening require explicit design, implementation and validation rather than comments or configuration claims.
