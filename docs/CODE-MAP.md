# Complete code map

Use this reference with the [developer handbook](../DEVELOPER.md). It covers maintained application code, browser code, process adapters, infrastructure, scripts, configuration and tests. Each row describes the responsibility of the linked file; cross-module execution and invariants are explained in the handbook.

## Scope and navigation

- [Application core and shared contracts](#application-core-and-shared-contracts)
- [Cloud services and adapters](#cloud-services-and-adapters)
- [Analysis runtime](#analysis-runtime)
- [Signing runtime](#signing-runtime)
- [Worker event protocol](#worker-event-protocol)
- [Browser modules and local assets](#browser-modules-and-local-assets)
- [Infrastructure](#infrastructure)
- [Installation and development scripts](#installation-and-development-scripts)
- [Container assets and scanner pins](#container-assets-and-scanner-pins)
- [Tests and fixtures](#tests-and-fixtures)
- [Repository configuration and documentation](#repository-configuration-and-documentation)

`dist/`, `installationpackage/` and `node_modules/` are generated or external, not additional maintained implementations. Build the first two from their source; do not document or patch bundled copies of dependency code. Images are assets rather than executable logic. Local Azure planning/evidence files describe deployment work, not runtime business authority.

## Application core and shared contracts

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/server.ts](../src/server.ts) | Web composition root: parses mode flags, constructs real adapters, binds settings/event seams, starts background recovery, listens and stops timers/server on termination. |
| [src/app.ts](../src/app.ts) | Express assembly, security headers, language cookie, liveness/readiness, platform-trusted page access, static assets and explicit local/cloud route isolation. |
| [src/models.ts](../src/models.ts) | Shared original-file byte limit and allowed simple filename/extensions; keep UI and server acceptance consistent. |
| [src/check-in.ts](../src/check-in.ts) | Description/department limits, safe own-history list projection and visual check-in stages; not signing authorization. |
| [src/admin-models.ts](../src/admin-models.ts) | Browser/server administration schemas: groups, revisions, certificate bindings/requests, model catalog/capacity, timestamp URLs and retention confirmation. |
| [src/release-models.ts](../src/release-models.ts) | Release-view states, signature/timestamp outcome and strict release-audit payload. |
| [src/email-models.ts](../src/email-models.ts) | Validated mailboxes, provider settings/drafts, Exchange proof status, outcome/pending messages and test-mail contracts. Password input and persisted version references are distinct. |
| [src/scanner-models.ts](../src/scanner-models.ts) | Scanner names, stable numeric version comparison, historical baseline versions, current/latest status and update confirmations. |
| [src/worker-settings-models.ts](../src/worker-settings-models.ts) | Shared worker mode, native 60/120-second interval, revisioned save request and operation/status view contracts. |
| [src/operational-models.ts](../src/operational-models.ts) | Finite event catalog/descriptions/severity, privacy-limited context, error classification and bounded log-query/view schemas. |
| [src/operations.ts](../src/operations.ts) | Structured console event validation/emission and per-async-execution GUID context; extracts only safe error metadata. |
| [src/risk-levels.ts](../src/risk-levels.ts) | Stable risk protocol labels, legacy-label normalization and one automatic-approval threshold calculation shared by readers/writers. |
| [src/i18n.ts](../src/i18n.ts) | DE/EN language validation, cookie/translation helpers and safe presentation mappings for stable service messages. Does not translate stored AI reports. |
| [src/navigation.ts](../src/navigation.ts) | Shared role-to-page ordering used for allowed navigation and default page selection. |
| [src/layout.ts](../src/layout.ts) | Validated title and escaped shared HTML shell, navigation, branding and compact language control. |
| [src/pages.ts](../src/pages.ts) | Shared stylesheet and local/non-cloud page rendering; cloud workflow markup belongs to cloud routes/admin page. |
| [src/branding.ts](../src/branding.ts) | Reads only fixed branding filenames, validates raster signatures/size and surfaces corrupted or unavailable custom data. |
| [src/version.ts](../src/version.ts) | Built application version maintained by the version helper/hook; distinct from npm's package version. |
| [src/checksum.ts](../src/checksum.ts) | Guarded local-test routers for bounded byte hashing and optional simulated submission; unavailable in normal production mode. |
| [src/submission-simulation.ts](../src/submission-simulation.ts) | In-memory submission/audit/approval seam for explicit loopback workflow simulation; never a production store or signer. |
| [src/security-simulation.ts](../src/security-simulation.ts) | Deterministic local security-review scenarios and versioned simulated results; no real code execution or AI call. |
| [src/approval-routes.ts](../src/approval-routes.ts) | Local simulation approval endpoints and simulated-role checks, separate from authenticated cloud release routes. |
| [src/data/audit-store.ts](../src/data/audit-store.ts) | Minimal local audit-store seam and deliberately unavailable default adapter, preventing assumed production persistence. |

## Cloud services and adapters

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/cloud/config.ts](../src/cloud/config.ts) | Validates cloud environment, trusted endpoints/IDs, lowercase flags and incompatible local modes before services are constructed. |
| [src/cloud/routes.ts](../src/cloud/routes.ts) | Cloud HTTP middleware/endpoints, session versus bearer identity, CSRF, bounded upload admission, status/approval/download APIs, errors and cloud workflow page rendering. |
| [src/cloud/service.ts](../src/cloud/service.ts) | Owns manifest/business-event schemas, source validation, durable check-in and legacy submit, own-history pagination and evidence-confirmed report/status reads. |
| [src/cloud/store.ts](../src/cloud/store.ts) | Blob `ObjectStore`/`AnalysisStore` adapter: create-only writes, existing-write conflict handling, bounded requests, pagination and renewable leases. |
| [src/cloud/auth.ts](../src/cloud/auth.ts) | Actor contract, Entra JWT verification, platform-principal parsing, typed authentication failures and role-page selection. Header parsing requires a trusted platform caller. |
| [src/cloud/membership.ts](../src/cloud/membership.ts) | Transitive Graph group membership and policy-revision-aware role resolution/readiness; failures cannot grant workflow access. |
| [src/cloud/role-cache.ts](../src/cloud/role-cache.ts) | Short-lived role-result cache shared by authorization adapters; injected clock supports expiry tests. |
| [src/cloud/administration.ts](../src/cloud/administration.ts) | Applicable active Owner/Contributor ARM checks, safe pagination and combined workflow/admin authorization, including independent admin recovery from policy failure. |
| [src/cloud/access-policy.ts](../src/cloud/access-policy.ts) | Revision/ETag-protected current policy, immutable history/initialization marker, certificate operation locks and bounded Entra group lookup/search. |
| [src/cloud/admin-errors.ts](../src/cloud/admin-errors.ts) | Shared administration-unavailable error type, avoiding error-class duplication between adapters and route handlers. |
| [src/cloud/admin-routes.ts](../src/cloud/admin-routes.ts) | Administrator gate, bounded schemas, intent/completion audit wrapper and group, certificate, model, WORM, email, scanner and operational-log endpoints. |
| [src/cloud/admin-page.ts](../src/cloud/admin-page.ts) | Escaped server-rendered administration tabs/forms/dialogs and their DOM contract with browser administration modules. |
| [src/cloud/certificate-names.ts](../src/cloud/certificate-names.ts) | Canonical Vault certificate names and display-name tag mapping; callers must not use a display label as an unchecked resource path. |
| [src/cloud/certificate-binding.ts](../src/cloud/certificate-binding.ts) | Resolves requestor-group certificate mapping, rejects ambiguity and checks expiry at check-in/approval without claiming signer-level validation. |
| [src/cloud/certificates.ts](../src/cloud/certificates.ts) | Controlled OpenSSL pipes and certificate validation plus managed-identity Vault CSR/import/merge/list/soft-delete operations. |
| [src/cloud/signing-workflow.ts](../src/cloud/signing-workflow.ts) | Validates byte-identical activation/audit records and reconciles imported usable certificates; no activation from a CSR alone. |
| [src/cloud/static-analysis.ts](../src/cloud/static-analysis.ts) | PSSA/Semgrep engine routing, pending/report paths, request/result/audit schemas and scanner-state types; baseline defaults preserve old manifests. |
| [src/cloud/secret-scan.ts](../src/cloud/secret-scan.ts) | Gitleaks engine/version, redacted finding/report/audit schemas and report path; excludes plaintext secret material. |
| [src/cloud/security-assessment.ts](../src/cloud/security-assessment.ts) | AI prompt/report versions, per-section/full-file assessment bounds, coverage validation, English/current and historical disclaimers, assessment audit contract. |
| [src/cloud/security-rating.ts](../src/cloud/security-rating.ts) | Deterministic versioned risk floors combining confirmed static, secret and AI results; never silently lowers model risk. |
| [src/cloud/foundry-client.ts](../src/cloud/foundry-client.ts) | Validated OpenAI settings, managed-identity structured-output transport, bounded 429 retry policy and finite safe Foundry error reasons. |
| [src/cloud/foundry.ts](../src/cloud/foundry.ts) | Legacy synchronous analyzer interface/adapter, English narrative prompt and review schema; distinct from scanner-backed security assessment. |
| [src/cloud/analysis-models.ts](../src/cloud/analysis-models.ts) | Same-account ARM deployment/catalog/capacity queries, model capability validation, quota/SKU checks and controlled provisioning/scaling. |
| [src/cloud/releases.ts](../src/cloud/releases.ts) | Evidence digest, first-writer decisions/audits, authoritative release projection, leased signing/recovery, safe result mail outcomes and own-user verified downloads. |
| [src/cloud/timestamp.ts](../src/cloud/timestamp.ts) | RFC 3161 requests/probes through OpenSSL, response/imprint/time checks and bounded warning outcomes; not TSA trust-chain verification. |
| [src/cloud/audit-retention.ts](../src/cloud/audit-retention.ts) | Audit-container-only ARM policy reads/activation, ETag lock verification and fixed cost-analysis portal link. WORM activation is irreversible in this UI. |
| [src/cloud/email-settings.ts](../src/cloud/email-settings.ts) | Prepare revisioned email settings, validate Exchange readiness and manage exact SMTP password versions at the fixed secret path. |
| [src/cloud/exchange-setup.ts](../src/cloud/exchange-setup.ts) | Read and validate installed signer/sender proof from Azure tags; determines whether Exchange is selectable and fixes the sender offered by the UI. |
| [src/cloud/email-notifications.ts](../src/cloud/email-notifications.ts) | Graph user/mail adapter, outcome message construction, immutable acceptance/rejection receipts and outcome/pending notification worker. Unknown acceptance blocks resend. |
| [src/cloud/smtp-mailer.ts](../src/cloud/smtp-mailer.ts) | Provider routing to Graph/SMTP; bounded DNS, prohibited-address checks, pinned host/TLS identity, versioned password retrieval and safe dispatch-error classification. |
| [src/cloud/email-tests.ts](../src/cloud/email-tests.ts) | Create-only expiring test requests and status projection/processing using the same durable delivery protocol, without saving ordinary email policy. |
| [src/cloud/scanner-catalog.ts](../src/cloud/scanner-catalog.ts) | Bounded/cached official release queries and Gitleaks checksum lookup; refuses untrusted version/build selection. |
| [src/cloud/scanner-image.ts](../src/cloud/scanner-image.ts) | Fixed derivative-image build context/manifest and bounded archive construction; no submitted source or caller-supplied Dockerfile. |
| [src/cloud/scanner-updates.ts](../src/cloud/scanner-updates.ts) | Persisted leased scanner operation and orchestration backend seam; audited build/activation/verification/rollback/restart handling and explicit uncertain resolution. |
| [src/cloud/scanner-azure.ts](../src/cloud/scanner-azure.ts) | Azure ownership/permission/protocol discovery, ACR build/poll, guarded image activation, execution verification and version-proof publication. |
| [src/cloud/administration-state.ts](../src/cloud/administration-state.ts) | Bounded typed Blob state and shared renewable management lease for scanner/worker operations. |
| [src/cloud/worker-administration.ts](../src/cloud/worker-administration.ts) | Durable coordinated worker reconfiguration, mutation admission, restart recovery and immutable operation evidence. |
| [src/cloud/worker-azure.ts](../src/cloud/worker-azure.ts) | Owned-job discovery, constrained coordination-resource provisioning, drain/trigger/template patches and configuration readback. |
| [src/cloud/operational-logs.ts](../src/cloud/operational-logs.ts) | Managed-identity fixed Log Analytics query, bounded validated filters/results, event-time ordering and safe query failures. |

## Analysis runtime

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/analysis/main.ts](../src/analysis/main.ts) | Analysis process entry: validate environment/identity, verify installed scanners, compose adapters/event mode and record one correlated execution. |
| [src/analysis/worker.ts](../src/analysis/worker.ts) | Pending discovery, bounded queue intake, lease renewal, source/report/audit checks, per-stage scanning, report reuse, downstream handoff and poison handling. |
| [src/analysis/queue.ts](../src/analysis/queue.ts) | Queue interface/Azure adapter, visibility/deferral, completion and poison-message operations; transport acknowledgement is not business completion. |
| [src/analysis/process.ts](../src/analysis/process.ts) | Explicit environment allowlist for child tools; excludes inherited Azure/managed-identity credentials. |
| [src/analysis/powershell.ts](../src/analysis/powershell.ts) | Writes original to isolated temporary input, selects pinned PSSA runner, bounds process/output and validates analyzer JSON. |
| [src/analysis/semgrep.ts](../src/analysis/semgrep.ts) | Version-selected Semgrep invocation with local rules, restricted flags/environment and strict complete-result validation. |
| [src/analysis/gitleaks.ts](../src/analysis/gitleaks.ts) | Version-selected source secret scan, redaction, exit/output validation and metadata-only findings. |
| [src/analysis/assessment.ts](../src/analysis/assessment.ts) | Secret-line redaction, scanner context, Unicode-safe overlapping chunks, English structured prompts, one corrective attempt, excerpt validation and full-file merge/coverage. |
| [src/analysis/scanner-health.ts](../src/analysis/scanner-health.ts) | Installed manifest/version discovery and executable smoke/version checks, also used during non-root image builds. |

## Signing runtime

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/signing/main.ts](../src/signing/main.ts) | Signer process entry: activation gate, distinct managed identity, release/mail composition and scheduled/event dispatch with execution diagnostics. |
| [src/signing/config.ts](../src/signing/config.ts) | Validates signer-specific storage, identity, tenant and Vault environment before work. |
| [src/signing/cycle.ts](../src/signing/cycle.ts) | Scheduled phase budgets/order and typed event dispatch; rereads release evidence rather than trusting queue signals. |
| [src/signing/authenticode.ts](../src/signing/authenticode.ts) | Implements `ScriptSigner`: current protected certificate selection/revalidation, controlled Authenticode subprocess and remote detached signing/verification. |
| [src/signing/algorithms.ts](../src/signing/algorithms.ts) | Cryptographic registry: accepted key types/strength, Vault algorithm/input, verification and Authenticode support; current active entry is RS256. |
| [src/signing/detached.ts](../src/signing/detached.ts) | Strict detached artifact/timestamp format and verification against expected original/certificate; no independent certificate-chain trust claim. |
| [src/signing/probe.ts](../src/signing/probe.ts) | Synthetic deployment probe for identity, certificate and Blob/signing access under `deployment-probes/`; not a real user release. |
| [src/signing/probe-main.ts](../src/signing/probe-main.ts) | Explicit probe CLI composition root; separate from the normal signer entry point. |

## Worker event protocol

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/workers/events.ts](../src/workers/events.ts) | Strict event kinds, durable Blob outbox/claims/postponement/quarantine/bootstrap and best-effort publication plus periodic recovery. |
| [src/workers/reconcile.ts](../src/workers/reconcile.ts) | Page-by-page adoption/reconciliation of existing manifests and mail tests with durable continuation events. |
| [src/workers/signing-queue.ts](../src/workers/signing-queue.ts) | Bounded signing queue drain, outbox leases, work deferral, remove-before-ack ordering and retry/quarantine diagnostics. |

## Browser modules and local assets

| File | Responsibility and maintenance boundary |
| --- | --- |
| [src/browser/pilot.ts](../src/browser/pilot.ts) | Cloud UI entry point, API/session handling, identity refresh, check-in/history/selection/polling, safe download binding and submodule initialization. |
| [src/browser/language.ts](../src/browser/language.ts) | Compact DE/EN click handling, current-language no-op, unsaved-change confirmation and query-preserving full navigation. |
| [src/browser/approvals.ts](../src/browser/approvals.ts) | Pending/auditor list loading, selection, audit/detail rendering and decision submission followed by authoritative list refresh. |
| [src/browser/approval-audit.ts](../src/browser/approval-audit.ts) | Validated business-audit projection into human-readable phase history and optional technical JSON. |
| [src/browser/audit-results.ts](../src/browser/audit-results.ts) | Safe static/secret/AI result-card projection and DOM rendering, including localized labels without rewriting stored narratives. |
| [src/browser/administration.ts](../src/browser/administration.ts) | Administration forms/dialog state, revisioned policy/group/model/certificate/email/WORM interactions, busy/permission guards and secret cleanup. |
| [src/browser/scanner-updates.ts](../src/browser/scanner-updates.ts) | Per-scanner installed/latest/update controls, confirmation and operation polling; backend owns update state and permissions. |
| [src/browser/worker-settings.ts](../src/browser/worker-settings.ts) | Scheduled/Event radio buttons and timer, confirmation, revisioned save and progress/error polling under General. |
| [src/browser/operational-logs.ts](../src/browser/operational-logs.ts) | Automatic filter refresh, bounded API view and bilingual metadata details, preserving meaningful zeros and ignoring stale responses. |
| [src/browser/tabs.ts](../src/browser/tabs.ts) | Shared keyboard-accessible tab/panel synchronization, used by check-in and administration. |
| [public/checksum.js](../public/checksum.js) | Plain browser script for explicit local checksum/upload simulation; not the cloud Pilot API implementation. |
| [public/approvals.js](../public/approvals.js) | Local simulated-approver UI and test-role selection, independent of production Entra authorization. |
| [public/simulation-audit.js](../public/simulation-audit.js) | Read-only display of local in-memory simulation audit. |
| [public/yeti-logo.png](../public/yeti-logo.png) | Default raster logo, copied during build; no executable behavior. |

## Infrastructure

Existing resource references do not imply new resource creation. Read each module's parameter descriptions and role scopes before changing it.

| File | Responsibility and maintenance boundary |
| --- | --- |
| [infra/subscription.bicep](../infra/subscription.bicep) | Subscription-scope installation entry, tagged solution RG and foundation-module invocation. |
| [infra/main.bicep](../infra/main.bicep) | Core identities, network/subnets, private Blob storage/DNS, Foundry deployment, web hosting/settings and foundation roles. Staged enablement supports installer sequencing. |
| [infra/resource-names.bicep](../infra/resource-names.bicep) | Shared deterministic functional/legacy resource-name function; must agree with the PowerShell helper. |
| [infra/analysis.bicep](../infra/analysis.bicep) | Private analysis queues/networking, ACR, worker environment/identity/roles and optional job; Schedule/Event selection is explicit. |
| [infra/administration.bicep](../infra/administration.bicep) | Private certificate/configuration administration foundation and scoped web rights, including audit-retention capabilities. |
| [infra/signing.bicep](../infra/signing.bicep) | Distinct signer identity, remote-sign-only rights, artifact/decision access, secret-scoped SMTP roles and gated Manual/Schedule/Event job. |
| [infra/website-auth.bicep](../infra/website-auth.bicep) | App Service Easy Auth configuration against the intended Entra application/login identity; deployed after federation prerequisites. |
| [infra/model-management.bicep](../infra/model-management.bicep) | Separately scoped model-management control-plane permission definition/assignment for administration. |
| [infra/model-quota.bicep](../infra/model-quota.bicep) | Subscription usage-read capability needed for model quota evaluation; not unrestricted model provisioning. |
| [infra/operational-logging.bicep](../infra/operational-logging.bicep) | Managed-identity-queryable Log Analytics workspace and selected web/container diagnostics; default 30-day operational retention, no HTTP/auth logs or Blob-WORM changes. |
| [infra/scanner-updates.bicep](../infra/scanner-updates.bicep) | Optional narrowly scoped ACR/job update rights; not enabled by ordinary application code deployment. |
| [infra/worker-events.bicep](../infra/worker-events.bicep) | Optional worker outbox/signing queues and producer/consumer permissions; coordinate with code, hosting recovery and trigger flags. |
| [infra/worker-administration.bicep](../infra/worker-administration.bicep) | Separately approved web-management bootstrap for both worker templates and storage coordination resources, with conditional event-data-role delegation. |

## Installation and development scripts

PowerShell entry scripts contain detailed English comment-based help. Use `Get-Help <script> -Full`; shared helpers are dot-sourced by those entry scripts rather than intended as independent deployments.

| File | Responsibility and maintenance boundary |
| --- | --- |
| [scripts/install-codesigning.ps1](../scripts/install-codesigning.ps1) | Guided installation orchestrator: prerequisites/target/permissions, model/network/resource setup, code/images, identity federation and staged verification/enablement. |
| [scripts/Update-Azure.ps1](../scripts/Update-Azure.ps1) | Owned-installation discovery, test/build contexts, immutable image/ZIP publication, scanner-history preservation and verified per-component rollout/rollback. |
| [scripts/Setup-Email.ps1](../scripts/Setup-Email.ps1) | Explicit Exchange administrator workflow, sender/tenant validation, installed signer discovery, scoped permissions and verified setup tags; no SMTP/app-policy activation or mail send. |
| [scripts/Azure-Network.ps1](../scripts/Azure-Network.ps1) | Canonical IPv4/CIDR parsing, overlap checks, planned subnet allocation and Azure network-conflict validation. |
| [scripts/Azure-ResourceNames.ps1](../scripts/Azure-ResourceNames.ps1) | Normalize functional base names and generate type-valid deterministic resource names matching Bicep, retaining legacy behavior. |
| [scripts/Codesigning-Branding.ps1](../scripts/Codesigning-Branding.ps1) | Validate raster branding, stage/atomically publish via Kudu, verify SHA-256 and preserve data outside deployment ZIP. |
| [scripts/Installation-Package.ps1](../scripts/Installation-Package.ps1) | Detect packaged mode, validate v2 manifest paths/hashes/web artifact and read the compiled version without Node.js or a source checkout. |
| [scripts/Scanner-Versions.ps1](../scripts/Scanner-Versions.ps1) | Normalize/preserve job tags, publish verified image/version protocol proof and inject trusted scanner history into generated analysis build contexts. |
| [scripts/build-package.mjs](../scripts/build-package.mjs) | Recreate dedicated install-package output and a deployable web ZIP with production dependencies; emit per-file hashes/version/source manifest, not publisher signing. |
| [scripts/Release-Package.ps1](../scripts/Release-Package.ps1) | Verify a stable package's manifest and tested commit, then archive all installation files without hidden-file loss or overwriting existing ZIPs. |
| [scripts/install-hooks.mjs](../scripts/install-hooks.mjs) | Install/configure the repository's version/test/package commit hook, with Git/path validation. |
| [scripts/update-version.mjs](../scripts/update-version.mjs) | Compute version from committed/staged state and date, safely stage the application-version file and reject invalid/rollback cases. |
| [scripts/build-version.mjs](../scripts/build-version.mjs) | Stamp the compiled version with the source branch outside main without changing the tracked numeric base. |
| [scripts/verify-detached.mjs](../scripts/verify-detached.mjs) | Standalone recipient CLI to verify original bytes/signature against a trusted fingerprint and optional timestamp relationship; no npm/Azure requirement. |
| [.githooks/pre-commit](../.githooks/pre-commit) | Version bump/stage, isolated test execution and generated-package refresh; failure prevents the local commit. |
| [.githooks/pre-push](../.githooks/pre-push) | Block internal agent refs, configured private-history ancestry and local-only branch exports. |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml), [.github/workflows/main-policy.yml](../.github/workflows/main-policy.yml) | Read-only application/infrastructure tests and main packaging, isolated release publication, and trusted same-repository dev-to-main source checks. |

## Container assets and scanner pins

| File | Responsibility and maintenance boundary |
| --- | --- |
| [worker/Dockerfile](../worker/Dockerfile) | Analysis runtime with production Node dependencies, PowerShell/PSSA, Semgrep venv, Gitleaks/archive installation and non-root health check. |
| [worker/signing.Dockerfile](../worker/signing.Dockerfile) | Signer runtime with OpenSSL/OpenAuthenticode and separate Linux validation stage required by the final image. |
| [worker/powershell/Invoke-StaticAnalysis.ps1](../worker/powershell/Invoke-StaticAnalysis.ps1) | Controlled PSSA runner: select requested module, parse/analyze source without running it and emit normalized bounded findings. |
| [worker/powershell/requirements.psd1](../worker/powershell/requirements.psd1) | Pinned base PSScriptAnalyzer module version consumed by image construction/runner. |
| [worker/semgrep/requirements.txt](../worker/semgrep/requirements.txt) | Pinned baseline Semgrep dependency for the isolated venv. |
| [worker/semgrep/rules.yaml](../worker/semgrep/rules.yaml) | Local Python/Java/JavaScript static rules; versioned source policy, not downloaded user-controlled registry configuration. |
| [worker/gitleaks/install.mjs](../worker/gitleaks/install.mjs) | Install pinned Gitleaks release with bounded download/checksum/architecture validation during image build. |
| [worker/gitleaks/requirements.json](../worker/gitleaks/requirements.json) | Pinned Gitleaks release/checksum metadata used by its installer. |
| [worker/gitleaks/config.toml](../worker/gitleaks/config.toml) | Gitleaks configuration enabling the intended default rule set. |
| [worker/scanners/archive.mjs](../worker/scanners/archive.mjs) | Preserve version-selected scanner tools under the shared archive layout for old queued requests. |
| [worker/scanners/versions.json](../worker/scanners/versions.json) | Three-tool baseline manifest validated against installed binaries; derivative/application builds can preserve newer installation history. |
| [worker/signing/sign.ps1](../worker/signing/sign.ps1) | Bounded job-driven Authenticode sign/verify adapter, protected Vault key/algorithm checks, identity use and timestamp fallback/outcome report. Never executes submitted source. |

## Tests and fixtures

The package script explicitly selects core suites. Real external-tool suites and PowerShell infrastructure suites are separate; their presence does not mean they run automatically under `npm test`.

| File | Behavior protected |
| --- | --- |
| [test/app.test.ts](../test/app.test.ts) | Runtime isolation, security/layout/language behavior, route availability and local simulated workflow surfaces. |
| [test/cloud.test.ts](../test/cloud.test.ts) | Cloud identity/route/service adapters, durable submission, policy/administration/model/mail/logging contracts and failure/privacy handling. |
| [test/authorization.test.ts](../test/authorization.test.ts) | Current group/RBAC-based access, denial/failure boundaries and protected role surfaces. |
| [test/static-analysis.test.ts](../test/static-analysis.test.ts) | Scanner-backed check-in pipeline, report/audit integrity, retries/historical compatibility, risk/approval/signing/mail lifecycle and diagnostics. |
| [test/assessment.test.ts](../test/assessment.test.ts) | Model prompt/input safety, redaction, strict excerpts/lines, correction/429 handling and complete large-file chunk coverage/English aggregation. |
| [test/worker-events.test.ts](../test/worker-events.test.ts) | Outbox preparation/publication, duplicate delivery, claims/deferral/recovery, bounded adoption and signing event processing. |
| [test/worker-settings.test.ts](../test/worker-settings.test.ts) | Durable mode/interval changes, admission/drain/restart recovery, shared Blob leases, fixed Azure grants, identity-safe trigger patches and conflict handling. |
| [test/scanner-updates.test.ts](../test/scanner-updates.test.ts) | Official catalog/image context, leased update lifecycle, restart/uncertainty, rollback and guarded Azure operations. |
| [test/audit-results.test.ts](../test/audit-results.test.ts) | Validated browser result projection, localized labels and display of scanner/AI findings without inventing evidence. |
| [test/access-policy.test.ts](../test/access-policy.test.ts) | Policy revision/history/initialization, conditional writes, current groups and certificate-operation locking. |
| [test/audit-retention.test.ts](../test/audit-retention.test.ts) | Positive disabled detection, conflicting status/ETag and explicit irreversible WORM create/lock verification. |
| [test/certificates.test.ts](../test/certificates.test.ts) | Public/PFX validation and certificate management/protection with controlled adapters; failures cannot activate unusable material. |
| [test/certificate-binding.test.ts](../test/certificate-binding.test.ts) | Requestor-group ambiguity/selection and expiry checks for captured certificate binding. |
| [test/algorithms.test.ts](../test/algorithms.test.ts) | Key/algorithm requirements and parity of application/standalone verifier registries. |
| [test/detached-signing.test.ts](../test/detached-signing.test.ts) | Detached signing/verifying, original/certificate integrity, algorithm rejection and adapter boundaries. |
| [test/timestamp.test.ts](../test/timestamp.test.ts) | RFC 3161 request/response validation, imprint binding and timestamp failure handling. |
| [test/version.test.mjs](../test/version.test.mjs) | Version helper/hook behavior using isolated temporary Git repositories, including counters and date/staged-state edge cases. |
| [test/package.test.mjs](../test/package.test.mjs) | Generated package inventory/hashes/version/validation assets and safe output behavior. |
| [test/infrastructure.test.ps1](../test/infrastructure.test.ps1) | PowerShell parsing plus offline/mocked networking, naming, installer/update and Exchange setup prerequisites/consent/recovery. |
| [test/scanner-updates.test.ps1](../test/scanner-updates.test.ps1) | Scanner image-proof tag preservation, trusted history and correct generated build-context behavior. |
| [test/powershell-analysis.test.ps1](../test/powershell-analysis.test.ps1) | Real pinned PSScriptAnalyzer runner/version, normal/invalid input and normalized findings. |
| [test/semgrep.test.mjs](../test/semgrep.test.mjs) | Real Semgrep adapter/rules across supported source languages; requires installed pinned tool. |
| [test/gitleaks.test.mjs](../test/gitleaks.test.mjs) | Real Gitleaks detection/redaction integration with synthetic inputs; requires pinned executable. |
| [test/authenticode.test.ps1](../test/authenticode.test.ps1) | Real OpenAuthenticode signing/verification round trips and modified-byte rejection; also runs in signer image validation. |
| [test/verify-authenticode.ts](../test/verify-authenticode.ts) | Compiled bridge/helper for Authenticode integration verification, packaged specifically for the signer validation stage. |
| [test/support/in-memory-audit-store.ts](../test/support/in-memory-audit-store.ts) | Test-only local audit-store adapter; deliberately not the production default. |
| [test/support/signing-certificate.ts](../test/support/signing-certificate.ts) | Synthetic certificate/key material generator for controlled signing tests; not production certificate provisioning. |
| [test/support/timestamp-authority.ts](../test/support/timestamp-authority.ts) | Controlled local timestamp-authority fixture for protocol tests; not an external trusted TSA. |

## Repository configuration and documentation

| File / directory | Responsibility |
| --- | --- |
| [LICENSE](../LICENSE) | Unmodified Apache License 2.0 text governing the project's original work unless otherwise noted; included in installation and runtime distributions. |
| [NOTICE](../NOTICE) | Project copyright attribution and boundary preserving third-party licenses; distributed alongside LICENSE. |
| [package.json](../package.json) | Project license identifier, ESM/runtime requirement, dependencies and exact build/test/start/package/hook commands. |
| [package-lock.json](../package-lock.json) | Reproducible dependency graph consumed by `npm ci`; not manually maintained API documentation. |
| [tsconfig.json](../tsconfig.json) | Strict NodeNext TypeScript application/test compilation into `dist/`. |
| [.markdownlint.json](../.markdownlint.json) | Allows the documentation's specific layout/badge/collapsible HTML elements and unwrapped prose/tables without disabling inline-HTML validation. |
| [.env.sample](../.env.sample) | Safe local defaults and example production setting names, no production credentials. |
| [.dockerignore](../.dockerignore) | Excludes unrelated files from container build contexts; generated minimal contexts remain an additional control. |
| [.gitignore](../.gitignore) | Keeps generated/local/dependency outputs outside maintained source. |
| [.gitattributes](../.gitattributes) | Repository text/line-ending handling. |
| [README.md](../README.md), [readme-de.md](../readme-de.md) | English and German user/operator instructions, deployment examples, configuration UI, costs and troubleshooting. |
| [DEVELOPER.md](../DEVELOPER.md) | English architecture, contracts, end-to-end flows and safe maintenance guidance. |
| [CHANGELOG.md](../CHANGELOG.md) | Application release history; documentation work does not itself create a release. |
| [docs/CODE-MAP.md](CODE-MAP.md) | This maintained file-level reference; update when adding/moving code. |
| [docs/images/](images/) | Operator-guide screenshots, not alternate UI implementations. |
| Local-only `.azure/` records (ignored) | Operator approvals, deployment plans and rollout evidence. Never publish installation-specific identifiers or production records; these files are not application policy. |

Untracked editor settings, exported design PDFs and machine-specific deployment/session data are not runtime source. Do not publish credentials or rewrite those files merely to make the maintained-code index exhaustive.
