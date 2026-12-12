# Automated Code Signature

[**English**](README.md) | [Deutsch](readme-de.md)

Documentation screenshots use anonymized demonstration identities and audit references.

<p align="center"><img src="./public/yeti-logo.png" alt="Automated Code Signature Logo" width="180"></p>
<p align="center"><strong>Secure, traceable and delegated code signing in Azure – with AI-assisted security assessment</strong></p>
<p align="center"><a href="#12-update"><img src="https://img.shields.io/badge/version-1.0.0-0A66C2" alt="Version 1.0.0"></a> <img src="https://img.shields.io/badge/platform-Azure%20App%20Service-0078D4?logo=microsoftazure" alt="Azure App Service"> <img src="https://img.shields.io/badge/Azure%20AI-Foundry-0078D4?logo=microsoftazure" alt="Azure AI Foundry"> <img src="https://img.shields.io/badge/Node.js-24%20LTS-5FA04E?logo=nodedotjs&logoColor=white" alt="Node.js 24 LTS"> <img src="https://img.shields.io/badge/PowerShell-7.4%2B-5391FE?logo=powershell&logoColor=white" alt="PowerShell 7.4 or later"></p>
<p align="center">PowerShell · Python · Java · JavaScript</p>

---

<p align="center"><a href="https://buymeacoffee.com/andreaslmuz"><img src="https://img.shields.io/badge/%E2%98%95-Buy_me_a_coffee-FFDD00?style=for-the-badge&logoColor=000000" alt="Buy me a coffee"></a></p>

<br>

## In this article

<p align="center"><a href="#1-why-code-signing-matters">Why code signing</a> &bull; <a href="#3-using-the-application">Using the application</a> &bull; <a href="#4-how-it-works">How it works</a> &bull; <a href="#5-when-signing-is-automatic--and-when-approval-is-required">Automatic signing or approval</a> &bull; <a href="#7-prerequisites">Prerequisites</a> &bull; <a href="#8-script-based-installation">Installation</a> &bull; <a href="#10-post-installation-configuration">Configuration</a> &bull; <a href="#12-update">Update</a> &bull; <a href="#13-troubleshooting">Troubleshooting</a></p>

<details>
<summary><b>All sections</b></summary>

1. [Why code signing matters](#1-why-code-signing-matters)
2. [What the solution provides](#2-what-the-solution-provides)
3. [Using the application](#3-using-the-application)
4. [How it works](#4-how-it-works)
5. [When signing is automatic – and when approval is required](#5-when-signing-is-automatic--and-when-approval-is-required)
6. [Roles](#6-roles)
7. [Prerequisites](#7-prerequisites)
8. [Script-based installation](#8-script-based-installation)
9. [Pipeline-based installation](#9-pipeline-based-installation)
10. [Post-installation configuration](#10-post-installation-configuration)
11. [Verifying signatures](#11-verifying-signatures)
12. [Update](#12-update)
13. [Troubleshooting](#13-troubleshooting)
14. [Security and limitations](#14-security-and-limitations)
15. [Further documentation](#15-further-documentation)

</details>

## Overview

Automated Code Signature is a web application that lets developers **have scripts and source code signed without access to the private key**. Every submitted file undergoes static analysis and an AI assessment before signing. Depending on the detected risk, it is **signed automatically** or submitted to an **approver for approval**. Every step is fully logged.

## 1. Why code signing matters

A digital signature answers two questions:

- **Where did the file come from?** The signature identifies who approved the file.
- **Has it changed since then?** Even a single changed line invalidates the signature.

This makes signatures the foundation for systems that run only trusted code – for example, through the PowerShell `AllSigned` execution policy or App Control.

> [!IMPORTANT]
> **Code signing is not quality assurance.** A valid signature guarantees neither secure nor error-free code, nor does it guarantee that every environment will allow execution.

The real risk lies in the **private key**: anyone who can use it can sign arbitrary code in the company's name. When code-signing certificates are stored as PFX files on developer machines or build servers, this protection is difficult to ensure – and there is no traceable record of who signed what and when.

## 2. What the solution provides

| Challenge | Solution |
| --- | --- |
| Developers must not have access to private keys | Keys are **non-exportable in Azure Key Vault**. Signing takes place exclusively in a separate, protected signing service (Azure Container Apps Job). |
| Signing must not happen “blindly” | Every file is checked beforehand by **static scanners** and an **AI analysis (Azure AI Foundry)** – without executing the code. |
| Not every signature needs human intervention | A configurable **approval slider** determines the risk threshold for automatic signing. |
| Responsibilities must be clear | Sign-in through **Microsoft Entra ID**; roles through Entra security groups. Every submission and approval is attributed to a person. |
| Signatures should remain verifiable over time | Optional **RFC 3161 timestamp**: the signature remains verifiable after the certificate expires. |
| Evidence for internal reviews and audits | Complete **audit trail** for each submission (audit GUID, SHA-256), optionally protected against modification and deletion in **WORM storage**. |

### What the risk assessment can – and cannot – do

The risk assessment is based **exclusively on static analysis**: scanners and AI read the source code, but **never execute it**. What the code actually does at runtime therefore remains unassessed – for example, dynamically downloaded content, behavior depending on the environment or inputs, or cleverly obfuscated logic.

The assessment is therefore **guidance, not a check with a security guarantee**. It gives the approver an **initial impression** and draws attention to suspicious areas. It does not replace the decision on whether a file may be signed:

- **“No security risk detected” does not mean “safe”** – only that static analysis found no concrete indications.
- AI assessments can miss findings or classify them incorrectly.
- Responsibility for the code remains with the **submitter** and, in the case of manual approval, also with the **approver**.

> [!IMPORTANT]
> The further the approval slider is set towards automatic signing, the more you rely solely on this static assessment. For sensitive environments, a strict setting ([section 5](#5-when-signing-is-automatic--and-when-approval-is-required)) and an additional code review in your own development process are therefore recommended.

## 3. Using the application

The application is available at `https://<App-Name>.azurewebsites.net/`. After Entra sign-in, the navigation shows all pages your groups are authorized to access.

The three business roles work as follows: **requestors** submit files, **approvers** approve them, and **auditors** review the records. Role permissions are described in [section 6](#6-roles); the technical background is explained in [section 4](#4-how-it-works).

### Submitting a file (requestor)

1. Open **Check-in**, select a file, enter a **Description** (maximum 4,000 characters) and **Department** (maximum 120 characters), then select **Upload**.
2. The **Status and security rating** tab shows the audit GUID and progress (Upload → Static code analysis → AI analysis → Security rating → Approval → Signing), refreshed every 10 seconds.
3. Once complete, the risk level, code description and reasoning appear. **Download** provides the signed PowerShell script; Python, Java and JavaScript offer **Download signature** and **Download original file**.

| 1. Enter the file and details | 2. Status during analysis | 3. Signed, download enabled |
| :---: | :---: | :---: |
| [![Check-in: enter a file](docs/images/checkin-upload.png)](docs/images/checkin-upload.png) | [![Check-in: status during analysis](docs/images/checkin-status-running.png)](docs/images/checkin-status-running.png) | [![Check-in: completed signing](docs/images/checkin-status-done.png)](docs/images/checkin-status-done.png) |

> [!WARNING]
> If an error or timeout occurs, **do not simply upload the file again** – every upload creates a new submission. First check the status of the displayed audit GUID.

### Approving (approver)

1. Open **Approver**. **Pending approvals** lists only check-ins awaiting a decision (date, filename, status, audit GUID).
2. Select a check-in. **Analysis results** shows the file, submitter, SHA-256, risk level, AI summary and status. The PSScriptAnalyzer/Semgrep, Gitleaks and AI reports can be expanded; the review and approval history follows below.
3. Enter a **Reason** and select **Approve and request signing** or **Deny**. The decided check-in disappears from the list; results and the audit trail remain visible.

| Pending approval (medium risk) | Expanded AI assessment |
| :---: | :---: |
| [![Pending approval with a reason](docs/images/approval-pending.png)](docs/images/approval-pending.png) | [![Expanded AI security assessment](docs/images/approval-details.png)](docs/images/approval-details.png) |
| **Manually approved** | **Automatically approved** |
| [![Manually approved check-in](docs/images/approval-approved.png)](docs/images/approval-approved.png) | [![Automatic approval](docs/images/approval-auto.png)](docs/images/approval-auto.png) |

Automatically approved operations are marked “automatically approved”. The approval slider determines when approval is automatic – see [section 5](#5-when-signing-is-automatic--and-when-approval-is-required).

### Reviewing (auditor)

- **Auditor** → **All check-ins and approvals** lists all operations. **Find a file** searches by filename (including partial, case-insensitive matches) or audit GUID.
- Selecting an entry displays the **audit trail**, grouped by check-in, analysis, approval, signing and download – every step recorded to the second, with the person or system service responsible and the result (e.g. scanner version, findings, risk level, decision with reason, certificate, hash of the signed file).
- Detailed results and the technical audit data (JSON) follow below. The page is read-only.

### Managing (administration)

Users with an active Azure **Owner** or **Contributor** role on the resource group can see **Administration**. It grants no upload, approval or audit permissions.

| Tab | Task | Details |
| --- | --- | --- |
| General | Email, WORM retention, cost analysis | [10.6](#106-email-notifications), [10.7](#107-protecting-audit-data-with-worm) |
| Certificates | Certificates, CSR, timestamps | [10.2](#102-providing-a-code-signing-certificate), [10.5](#105-configuring-a-timestamp-server) |
| Groups | Role groups and certificate assignments | [10.3](#103-assigning-role-groups) |
| Analysis | AI model, approval slider, scanner updates | [10.1](#101-ai-model-and-capacity), [10.4](#104-setting-the-approval-rule), [10.9](#109-keeping-scanners-up-to-date) |
| Operational logs | Filter technical events | [10.10](#1010-setting-up-operational-logging-optional) |

## 4. How it works

### Workflow overview

```mermaid
flowchart LR
  A[1 · Check-in<br/>Upload file] --> B[2 · Static analysis<br/>PSScriptAnalyzer / Semgrep]
  B --> C[Secret scan<br/>Gitleaks]
  C --> D[AI assessment<br/>Azure AI Foundry]
  D --> E{3 · Risk level<br/>vs. approval slider}
  E -->|within the threshold| F[Automatic approval]
  E -->|above the threshold| G[Approver:<br/>Approval or Deny]
  F --> H[4 · Signing<br/>Key Vault]
  G -->|Approval| H
  G -->|Deny| X[No signing]
  H --> I[5 · Download<br/>by submitter]
```

1. **Check-in** – An authenticated requestor uploads a file with a description and department. The original file, a manifest with a SHA-256 hash and an audit event are stored in private Azure Blob Storage. The submission receives a unique **audit GUID**.
2. **Analysis** – An isolated background job checks the file **without executing it**:
   - **Static analysis:** PSScriptAnalyzer for PowerShell, Semgrep with curated security rules for Python, Java and JavaScript.
   - **Secret scan:** Gitleaks searches for credentials. Detected secret values are never stored.
   - **AI assessment:** A language model in Azure AI Foundry assesses the code and scanner results, describes the code and explains the classification. AI report text (code description, reasoning, recommendations) is **always in English** – regardless of the DE/EN interface or the language in the code. Code excerpts are never translated; older reports that have already been audited remain unchanged.
3. **Security assessment and approval** – Scanner and AI results produce a risk level. The approval slider determines whether signing happens automatically or an approver must decide (see [section 5](#5-when-signing-is-automatic--and-when-approval-is-required)).
4. **Signing** – The signing service signs with the certificate determined at check-in through the requestor group. Without a group assignment, the valid code-signing certificate with the latest expiry date is used. **The private key never leaves Key Vault.**
5. **Download** – Only the original submitter can download the signed file.

### Supported files

| File type | Static analysis | Signature format | Download |
| --- | --- | --- | --- |
| PowerShell (`.ps1`) | PSScriptAnalyzer 1.25.0 | Authenticode, embedded | `<Name>.signed.ps1` |
| PowerShell script module (`.psm1`) | PSScriptAnalyzer 1.25.0 | Authenticode, embedded | `<Name>.signed.psm1` |
| PowerShell module manifest/data file (`.psd1`) | PSScriptAnalyzer 1.25.0 | Authenticode, embedded | `<Name>.signed.psd1` |
| Python (`.py`) | Semgrep 1.184.0 | detached RS256 signature | Original file + `<Name>.sig.json` |
| Java (`.java`) | Semgrep 1.184.0 | detached RS256 signature | Original file + `<Name>.sig.json` |
| JavaScript (`.js`) | Semgrep 1.184.0 | detached RS256 signature | Original file + `<Name>.sig.json` |

**Check-in limits:** valid UTF-8, no more than **1 MiB** (1,048,576 bytes), simple ASCII filename with a maximum of 204 characters.

**PowerShell modules:** submit each `.psm1` and `.psd1` file separately; module folders and ZIP packages are not supported. Static analysis, secret scanning and AI assessment cover only the submitted file, including import-time code and manifest references, not the contents of referenced modules, scripts or assemblies. Submitted modules/manifests are never imported or executed during analysis. References such as `RootModule` are not rewritten. When assembling the module, restore the original filenames of the downloaded signed files so those references still resolve; renaming alone does not change the signed contents.

<details>
<summary><b>How are large scripts analyzed?</b></summary>

- The AI reviews large scripts in full using overlapping chunks (up to 24,000 characters per call by default). All chunk results are merged without truncation; the highest risk level is retained.
- Line references point to the original file; secrets are removed before splitting. The audit report includes complete chunk coverage.
- Because cross-chunk relationships are not fully available in the model context, multi-part analyses receive **at least “Low security risk detected”** – even without concrete findings.
- If AI analysis of a large script fails or remains incomplete, **neither approval nor signing is possible**.
- Large scripts require more time and AI quota.
- The historical synchronous AI pilot (`POST /api/submissions`, not the signing check-in) remains limited to 24,000 characters.

</details>

### Azure architecture

```mermaid
flowchart TB
  U[User<br/>Browser] -->|Entra ID sign-in| W[Web app<br/>App Service B1]
  subgraph RG[Resource group · Default: RG-Codesigning]
    W --> S[(Storage account<br/>Blobs and queues · private)]
    W --> AI[Azure AI Foundry<br/>Deployment code-review]
    S --> J1[Analysis job<br/>job-pssa-*]
    J1 --> AI
    S --> J2[Signing job<br/>job-signing-*]
    J2 --> KV[Key Vault<br/>private · non-exportable keys]
    CR[Container Registry] -.-> J1
    CR -.-> J2
  end
  J2 -.->|optional| TS[RFC 3161<br/>timestamp server]
```

| Component | Azure resource |
| --- | --- |
| Web application | Linux App Service B1 with App Service Authentication and Managed Identity |
| Storage | Storage account (private access only) with blob containers and queues |
| AI | Azure AI Foundry (AIServices S0), model deployment `code-review` |
| Analysis | Container Registry, Container Apps environment and job `job-pssa-*` |
| Signing | Key Vault Standard (private), job `job-signing-*` with its own identity |
| Network | VNet with private endpoints and private DNS zones |
| Operational logs *(optional)* | Log Analytics workspace, see [10.10](#1010-setting-up-operational-logging-optional) |

By default, the analysis and signing jobs run **every minute on a schedule**. They can optionally be switched to event-driven processing through Storage Queues ([10.11](#1011-event-driven-workers-opt-in)).

All resources are located in one resource group (default `RG-Codesigning`, region `germanywestcentral`). The Entra app registration is a tenant-wide object outside the resource group. Container Apps also creates the managed resource group `ME-<BaseName>-<Identifier>` (`ME-cs-<Suffix>` in older installations).

## 5. When signing is automatic – and when approval is required

The decision depends on two things: the **risk level** determined by the analysis and the **slider level** set by an administrator.

### Step 1: Analysis determines a risk level

| Risk level | Meaning |
| --- | --- |
| 🟢 **No security risk detected** | no concrete indications (not a guarantee) |
| 🟡 **Low security risk detected** | grounds for suspicion or limited cross-chunk context |
| 🟠 **Medium security risk detected** | clear, understandable indications |
| 🔴 **High security risk detected** | concrete, evidenced location in the code |

Scanner findings set minimum levels: a detected **secret always results in “High”**, and a **Semgrep error in at least “Medium”**. The AI classification is never lowered.

### Step 2: The approval slider decides

The **Automatic signing** slider (Administration → Analysis → *Approval before signing*) has five levels, from green (strict) to red (no risk-based approval):

| Slider level | Automatically signed (after fully successful analysis) | Approver required |
| --- | --- | --- |
| **Manual approval** | no files | every file |
| **Low risk** | 🟢 no risk | 🟡 🟠 🔴 |
| **Medium risk** | 🟢 🟡 | 🟠 🔴 |
| **High risk** | 🟢 🟡 🟠 | 🔴 |
| **No approval** | 🟢 🟡 🟠 🔴 | not based on risk level |

[![Five-level approval slider in Administration](docs/images/configuration-approval-en.png)](docs/images/configuration-approval-en.png)

### Rules that always apply

- **Failed or incomplete analyses are never approved automatically** – not even with “No approval”.
- If analysis was interrupted by a **technical error**, an approver can still approve. They must first confirm a warning dialog; this is audited with the decision. **Exception:** approval remains blocked for large scripts with failed AI analysis.
- An approver decides with a **reason**. The first saved decision is final. A rejection (**Deny**) never results in signing.
- Slider changes take effect immediately, including for files already submitted but not yet decided. Existing decisions and signatures remain unchanged. Every change is stored in a tamper-evident record and audited.
- Settings that cannot be verified block automatic approvals.

> [!TIP]
> **Four-eyes principle:** If submission and approval must be performed by different people, assign the requestor and approver roles to **disjoint Entra groups**. The application does not enforce this technically – a member of both groups could approve their own submission.

<!-- -->

> [!NOTE]
> “No concerns detected” is **not a security guarantee**. Responsibility for the code remains with the submitter and, in the case of manual approval, also with the approver.

## 6. Roles

Roles are assigned through Microsoft Entra security groups. Nested groups are taken into account; multiple memberships combine permissions. Permissions are rechecked every 30 seconds.

| Role | Page | Can … |
| --- | --- | --- |
| **Code-Signing Requestor** | `/check-in` | submit files, track their own check-ins and download signed files |
| **Approver** | `/approvals` | view pending approvals and decide with Approval or Deny |
| **Auditor** (Audit.Reader) | `/audit` | search all check-ins and read the complete audit trail (read-only) |
| **Administrator** | `/admin` | configure the model, certificates, groups, approval rules, timestamps, email and WORM |

An administrator is anyone with an active Azure **Owner** or **Contributor** role on the resource group (or its parent subscription).

> [!IMPORTANT]
> Azure administration permissions grant **no** requestor, approver or auditor permissions in the application. These roles are assigned exclusively through the configured Entra groups.

## 7. Prerequisites

### Workstation for installation and updates

- Windows, Linux or macOS with **PowerShell 7.4** or later
- **Azure CLI** (current version), signed in with `az login`
- **No local Node.js or npm required** when using the prebuilt installation package. Node.js 24 remains the runtime in Azure; development and building your own package still require Node.js and npm.
- Network access to **Azure**; **GitHub** is only needed to download the release ZIP. Worker images are still built in Azure Container Registry, where their dependencies are downloaded.

### Azure

- [ ] Active subscription in Azure Public Cloud; the CLI account belongs to the same tenant (use `az account set --subscription <GUID>` if necessary).
- [ ] Permissions to create resource groups, deployments and role assignments – e.g. subscription **Owner** – plus read access to all VNets in the subscription (to check for address conflicts).
- [ ] Registered resource providers, or permission to register them, including `Microsoft.Web`, `Microsoft.Storage`, `Microsoft.CognitiveServices`, `Microsoft.Network`, `Microsoft.App`, `Microsoft.ContainerRegistry`, `Microsoft.KeyVault`.
- [ ] At least one generally available OpenAI model with Chat Completions, **Structured Outputs** and sufficient quota for the `DataZoneStandard` SKU is available in the target region (default `germanywestcentral`). The installer selects the model automatically; processing stays within the EU data zone.
- [ ] An available private IPv4 `/24` address range (default `172.16.0.0/24`) that does not overlap existing VNets.

### Microsoft Entra ID

- [ ] Permissions to create an app registration and a service principal.
- [ ] Admin consent for both Microsoft Graph application permissions **GroupMember.ReadBasic.All** and **Group.ReadBasic.All**.
- [ ] Entra security groups for requestors, approvers and auditors (can also be created and assigned after installation).
- [ ] Optional: Microsoft Authenticator for password less sign-in.

### Signing

- [ ] A code-signing certificate from an internal or public CA (RSA ≥ 2048 bits, code-signing EKU) trusted on the target systems – or the ability to request one through a CSR (see [configuration](#102-providing-a-code-signing-certificate)).

### Costs and organizational approval

Ongoing costs arise from App Service B1, Storage, private endpoints/DNS, Container Registry, job runtimes, Key Vault and AI usage (per analysis plus small test calls). Your organization must approve data processing, the region and model usage for internal source code.

## 8. Script-based installation

Installation consists of three steps: **Download package → Run installer → Configure application.**

### 7.1 Downloading the installation package

1. Download the prebuilt **installation ZIP** from [GitHub Releases](https://github.com/Kili69/automated-codesigning/releases).
   > ⚠️ Do not use **Source code (zip)** – that archive contains only source code, not the built installation package.
2. Extract the entire ZIP into a local folder.
3. In PowerShell, switch to the folder containing `package-manifest.json`. Run all subsequent commands from this folder.

The package contains the built application, scripts, Bicep templates, Dockerfiles and the ready-to-deploy web application at `artifacts/web.zip`, including all runtime dependencies. **Git, Node.js, npm, a repository clone or your own package build are not needed.** The scripts verify all package files, including the web ZIP, against the SHA-256 hashes in the manifest and deploy that ZIP unchanged. An adjacent source repository is neither built nor tested.

Package format **v2** is required. Older packages must be regenerated with the updated package build; simply replacing the installation scripts is not enough.

For development and building your own package, see the [developer documentation](DEVELOPER.md#reading-and-running-the-project).

### 7.2 Running the installer

`scripts\install-codesigning.ps1` creates the infrastructure, Entra app and web application, including analysis, administration and the signing service.

> [!TIP]
> Run the installer with **`-WhatIf`** first. This performs only read-only checks and the ARM preview – nothing is created or changed.

```powershell
az login
.\scripts\install-codesigning.ps1 `
  -SubscriptionId "<Subscription-GUID>" `
  -ResourceGroupName "RG-Codesigning" `
  -ResourceBaseName "codesigning" `
  -Location "germanywestcentral" `
  -NetworkCidr "172.16.0.0/24"
```

The script prompts interactively for missing required inputs. Before deployment, it shows the resource names, selected AI model and costs, and asks for confirmation.

| Parameter | Description | Default |
| --- | --- | --- |
| `-SubscriptionId` | GUID of the target subscription. The script prompts if omitted. | – |
| `-ResourceGroupName` | Resource group for all solution resources. | `RG-Codesigning` |
| `-ResourceBaseName` | Base name for resource names (required for a new installation). 2–30 characters: letters, digits, single hyphens; starts with a letter, ends with a letter or digit. | suggested `codesigning` |
| `-Location` | Azure region. A suitable model and available quota must exist there. | `germanywestcentral` |
| `-NetworkCidr` | Private `/24` address range; must not overlap existing VNets. | `172.16.0.0/24` |
| `-SiteTitle` | Displayed website title (1–100 characters). | `Automated Code signature` |
| `-BackgroundImagePath` | Custom background image (PNG, JPEG, WebP, max. 5 MiB). | white background |
| `-LogoIconPath` | Custom logo in the page footer (PNG, JPEG, WebP, max. 5 MiB). | included Yeti icon |
| `-WhatIf` | Checks and ARM preview only, no changes. | – |
| `-Approve` | Confirms costs, provider registrations, new Entra objects, deployment and **both** Graph permissions without prompting (for unattended runs). Without `-Approve`, Graph consent requires entering `GRAPH`. | – |

<details>
<summary><b>How are resource names constructed?</b></summary>

Type-appropriate names are derived from the base name and a stable twelve-character identifier (derived from the subscription and resource group). Example for `codesigning`:

| Resource type | Derived name |
| --- | --- |
| Web app / App Service plan | `app-codesigning-<Identifier>` / `asp-codesigning-<Identifier>` |
| Storage account | `stcodesignin<Identifier>` (lowercase letters/digits only, max. 24 characters) |
| Key Vault | `kv-codesign-<Identifier>` (max. 24 characters) |
| Container Registry | `crcodesigning<Identifier>` (no hyphens) |
| Foundry / VNet | `ai-codesigning-<Identifier>` / `vnet-codesigning-<Identifier>` |
| Analysis / signing job | `job-pssa-codesigning-<Identifier>` / `job-signing-codesigning-<Identifier>` |

- For Storage and Key Vault, hyphens are removed and the base name is shortened to ten or eight characters respectively if necessary; the identifier is retained in full.
- Identities, private endpoints and the Container Apps environment also receive derived names. System-defined DNS zones and internal container/subnet names remain unchanged.
- The base name is stored in the resource group tag `CodeSigningBaseName` and automatically reused on subsequent runs; a different base name is rejected.
- **Existing installations without this tag** retain their previous names. Omit `-ResourceBaseName` on subsequent runs.

</details>

<details>
<summary><b>How does the installer select the AI model?</b></summary>

- For a new installation, the installer selects the first suitable model in catalog order with confirmed Structured Outputs support, valid capacity and available quota for the EU data zone. You do not need to specify a model name or version.
- The selection is shown before deployment. If no suitable model is available, installation stops without falling back to another region.
- Initial capacity follows the Azure default.
- Subsequent installer runs retain the existing `code-review` model and its capacity.
- The model and capacity can be changed later in **Administration**.

</details>

New installations start **without role groups**. Regular users therefore initially see no functionality – this is expected. Continue with [configuration](#10-post-installation-configuration).

## 9. Pipeline-based installation

Instead of installing manually, you can also install the **prebuilt release ZIP** through Azure DevOps or GitHub Actions. The pipeline downloads the release, verifies it and invokes the same installer with `-Approve`.

### One-time preparation by an administrator

1. Create a **deployment identity** with **Workload Identity Federation (OIDC)** – without a client secret, with the Azure permissions from the [prerequisites](#7-prerequisites). This is not the eventual web app identity.
2. For unattended Entra app creation, this identity needs the Graph application permissions **`Application.ReadWrite.All`** and **`AppRoleAssignment.ReadWrite.All`** (with admin consent).
   > [!CAUTION]
   > These permissions are tenant-wide and highly privileged. Use them only in protected installation pipelines – do not run unreviewed pull requests or untrusted releases. The web app itself continues to receive only the two group-read permissions.
3. For private releases, store a **release-read token** as a protected secret. Never put tokens or certificate passwords in YAML.
4. Configure **environment approvals**, protected branches and access to the service connection.
5. The agent needs **PowerShell 7.4+, Azure CLI and GitHub CLI (`gh`)**, but no Node.js or npm. The pipeline identity and subscription must belong to the same tenant.

The release tag, exact ZIP asset name, subscription, region and a non-overlapping network must be explicitly specified. The installer also checks all package files against the SHA-256 manifest.

### Azure DevOps Pipelines

1. Create an Azure Resource Manager service connection with **Workload Identity Federation** (`codesigning-install` in the example).
2. Protect the `codesigning-install` environment with manual approval.
3. Create the variables `ReleaseTag`, `ReleaseAsset` (exact installation ZIP name), `AzureSubscriptionId` and the secret `ReleaseReadToken`; check the region and network.

<details>
<summary><b>Example YAML for Azure DevOps</b></summary>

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

1. Create a federated credential for the deployment identity with the subject `repo:<Organisation>/<Pipeline-Repository>:environment:codesigning-install`.
2. Set the variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` in the protected GitHub environment `codesigning-install`.
3. For private releases, also store `RELEASE_READ_TOKEN` as a secret with read-only access to the release repository.

<details>
<summary><b>Example workflow for GitHub Actions</b></summary>

```yaml
name: Install codesigning
on:
  workflow_dispatch:
    inputs:
      release_tag:
        description: Approved release tag
        required: true
      release_asset:
        description: Exact installation ZIP name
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

**Updating an existing installation through a pipeline:** download the desired release and run `scripts/Update-Azure.ps1 -Approve` instead of the installer. Groups, images and settings are retained. Do not force a new base name on older installations without one.

After every pipeline installation, check sign-in and group functionality with real users – the deployment identity is no substitute for an interactive administrator. [Configuration](#10-post-installation-configuration) is identical.

## 10. Post-installation configuration

Open the application at `https://<App-Name>.azurewebsites.net/`, sign in with an account that has the Azure **Owner** or **Contributor** role on the resource group and select **Administration**. A role assignment on an individual resource alone is not sufficient.

Administration has the tabs **General → Certificates → Groups → Analysis** and the read-only **Operational logs** tab.

### Checklist

| # | Step | Tab | Required |
| --- | --- | --- | --- |
| 1 | [Check the AI model and capacity](#101-ai-model-and-capacity) | Analysis | recommended |
| 2 | [Provide a code-signing certificate](#102-providing-a-code-signing-certificate) | Certificates | **yes** |
| 3 | [Assign role groups](#103-assigning-role-groups) | Groups | **yes** |
| 4 | [Set the approval rule (slider)](#104-setting-the-approval-rule) | Analysis | **yes** |
| 5 | [Configure a timestamp server](#105-configuring-a-timestamp-server) | Certificates | recommended |
| 6 | [Email notifications](#106-email-notifications) | General | optional |
| 7 | [Protect audit data with WORM](#107-protecting-audit-data-with-worm) | General | optional |
| 8 | [Customize branding](#108-customizing-branding) | – (script) | optional |
| 9 | [Keep scanners up to date](#109-keeping-scanners-up-to-date) | Analysis | recommended |
| 10 | [Set up operational logging](#1010-setting-up-operational-logging-optional) | Operational logs | optional |
| 11 | [Worker start mode and interval](#1011-event-driven-workers-opt-in) | General (one-time permission grant through Bicep) | optional |

> The screenshots show the **English interface with synthetic example data**. Use the compact **DE/EN switch** at the top right to change the language; the active language is highlighted in blue. Click images to enlarge them.

### 10.1 AI model and capacity

1. In the **Analysis** tab under **Language model for security analysis**, the status display shows the active deployment, model and version, and confirmed capacity (in Azure SKU units). Without confirmed data, it shows **Unconfirmed**.
2. Under **Model / version / deployment or provisioning SKU**, select an existing deployment or a suitable entry from the Azure model catalog. Disabled entries state the reason.
3. Set the **Model capacity** within the displayed Azure limits.
4. For a new model, select **Provision, test and save analysis model** and confirm the costs. The model becomes active only after a successful test.
   To change only the capacity of an existing deployment, select the deployment and **Save existing deployment capacity**.
5. Check the result in the status display or through **Reload model catalog**.

The model selection applies only to **new** check-ins; ongoing and historical analyses retain their model.

[![AI model, version and capacity](docs/images/configuration-model-en.png)](docs/images/configuration-model-en.png)

<details>
<summary><b>Details on model selection, data zone and permissions</b></summary>

- EU data zone or regional Standard SKUs are preferred. `ANALYSIS_MODEL_ALLOW_GLOBAL=true` also allows GlobalStandard – and therefore processing outside the EU.
- New models are deployed with the displayed version, SKU and capacity and tested through the Azure OpenAI v1 API using a small synthetic Structured Outputs request. Nothing is selected without a successful test; failed deployments remain in Azure for inspection.
- No other accounts/regions are selected and no existing deployments are replaced. New deployments use `NoAutoUpgrade`.
- Capacity changes are checked against Azure limits and available quota and require explicit cost confirmation; they may briefly affect ongoing requests.
- Provisioning and selection are audited.
- The web identity needs deployment-write permissions only on its own Foundry account and **Cognitive Services Usages Reader** on the subscription (quota reading only). The infrastructure templates grant these permissions.
- Further information: [Microsoft model overview](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure) · [Azure OpenAI pricing](https://azure.microsoft.com/en-us/pricing/details/azure-openai/). SKU capacity is a throughput setting, not a flat-rate price.

</details>

### 10.2 Providing a code-signing certificate

No signing takes place without a valid code-signing certificate. There are two options – **option A is recommended**, because the private key never exists outside Key Vault.

#### Option A: Request a certificate through a CSR (recommended)

1. **Certificates** tab → **Code-signing certificates** → **Create certificate request**.
2. Enter the certificate name (1–64 characters), common name, organization, country, RSA key length and desired validity. Additional subject fields are optional; the CA determines the actual validity.
3. Select **Create request in Key Vault**. The key is created as non-exportable in Key Vault (`exportable=false`), and the CSR downloads automatically (available again through **Download CSR**).
4. Submit the CSR to the internal or public CA using a code-signing template – see below for Microsoft AD CS.
5. On the pending request, select **Import signed response** and import the issued public **CER/CRT file or PEM chain** (not a CSR, P7B or PFX). It must match the request's private key and contain the code-signing EKU.

[![CSR dialog with certificate name and subject](docs/images/configuration-csr-en.png)](docs/images/configuration-csr-en.png)

<details>
<summary><b>Submitting a CSR to Microsoft AD CS</b></summary>

The CSR generated by Key Vault does not contain a Microsoft certificate template. Error **0x80094801 / CERTSRV_E_NO_CERT_TYPE** means AD CS needs the template specified – the CSR does not need to be recreated. Specify the template when submitting:

```powershell
certreq -submit -attrib "CertificateTemplate:CodeSigning" ".\request.csr" ".\signed.cer"
```

- Replace `CodeSigning` with the **internal template name** (not the display name) of your code-signing template.
- The template must include the code-signing EKU (`1.3.6.1.5.5.7.3.3`) and allow **Supply in the request** for the subject; the user needs Read and Enroll permissions.
- If the CA holds the request for approval, retrieve it after approval with `certreq -retrieve <Request-ID> ".\signed.cer"`.
- Then associate only `signed.cer` (or a PEM chain) through **Import signed response**. `certreq -accept` is not needed – the key stays in Key Vault.

Details: [Microsoft certreq documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1).

</details>

#### Option B: Import an existing PFX

1. Under **Import an existing PFX**, select a `.pfx` or `.p12` file (max. 512,000 bytes) – the import dialog opens.
2. Enter the password and select **Verify password** (leave empty for a password less PFX). An incorrect password displays **Incorrect password**; the dialog stays open. Verification itself creates nothing in Key Vault.
3. After successful verification, enter the certificate name (1–64 characters) and confirm with **Import certificate**.
4. Check for **READY** status and key protection in the certificate list.

You can cancel with **Cancel** or Escape until the import starts. Neither the PFX nor the password is stored in Blob Storage or logs; you must continue to keep existing PFX copies outside the vault secure.

| 1. Verify the password | 2. Enter the name and import |
| --- | --- |
| [![PFX password verification](docs/images/configuration-pfx-password-en.png)](docs/images/configuration-pfx-password-en.png) | [![Certificate name after successful verification](docs/images/configuration-pfx-name-en.png)](docs/images/configuration-pfx-name-en.png) |

> [!NOTE]
> Successfully importing a valid, protected certificate automatically and permanently **enables the signing workflow** (with an audit entry). Already approved, waiting submissions are then signed as well. A password check or a CSR alone enables nothing. If an error is unclear, reload the status first; do not blindly import again.

**Other certificate functions:** deletion requires re-entering the exact name (soft delete). Expired or missing certificates cannot be assigned to a group.

### 10.3 Assigning role groups

In the **Groups** tab under **Authorized Entra groups**, add existing Entra security groups for each role:

1. Enter the **Group name or object ID**. For a name search, enter at least the first two characters of the name and select **Find group**. If multiple matches are found, a dialog opens with names and object IDs – select exactly one group and **Use selected group**.
2. Save using the add button for the respective role:
   - **Code-Signing Requestor** – who may submit files
   - **Approver** – who grants manual approvals
   - **Auditor** – who may review all operations with read-only access
3. **Optional – certificate per requestor group:** select a group in the list, choose a certificate under **Signing certificate for the selected group** and select **Save certificate assignment**. Without an assignment, **Default: certificate with the latest expiry** applies.
4. Add users to the groups in Entra – the application does not modify group memberships.

[![Role groups with optional certificate assignment](docs/images/configuration-groups-en.png)](docs/images/configuration-groups-en.png)

Good to know:

- Up to **ten groups** per role. An **empty list blocks the role**.
- Changes are saved and audited immediately. Only object IDs are used internally.
- Search returns at most 20 matches; narrow the search term if necessary.
- Certificate assignments apply from the next check-in and are **permanently bound to the submission at check-in**.
- If a user belongs to multiple requestor groups with **different** certificates, their check-in is rejected until the assignment is unambiguous.
- Group changes can take effect with a short delay due to caching.
- To remove a group, select a saved group and **Remove selected group**.

### 10.4 Setting the approval rule

In the **Analysis** tab under **Approval before signing**, set the **Automatic signing** slider. The five levels are described in [section 5](#5-when-signing-is-automatic--and-when-approval-is-required).

> [!TIP]
> Start with **Manual approval** or **Low risk**. Relax the rule only after gaining experience with assessments of your scripts.

<details>
<summary><b>Notes for existing installations</b></summary>

- The former “Automatic signing” checkbox corresponds to **Medium risk** when enabled (including when no value has been saved), and **Manual approval** when disabled.
- Web, signing service and analysis worker must all be updated to the new version before saving slider settings.
- The signing service identity needs read permissions on the `configuration` container.

</details>

### 10.5 Configuring a timestamp server

1. **Certificates** tab → **Timestamps (RFC 3161)**: enter the URL of an RFC 3161 server, e.g. `http://timestamp.digicert.com`. Credentials and URL fragments are not allowed.
2. **Save timestamp server** – the application sends a test request (only a random hash value) and saves only if the response is valid.
3. The setting applies from the next check-in. An empty field disables timestamps.

For a self-hosted timestamp authority (TSA), see [Kili69/yeti-time-stamping](https://github.com/Kili69/yeti-time-stamping), an anonymous RFC 3161 service. For example, enter `https://tsa.example.test/tsa` and replace the example hostname with that of your installation. The endpoint must be reachable by both the web app (test request) and the signing job.

[![RFC 3161 timestamp server](docs/images/configuration-timestamp-en.png)](docs/images/configuration-timestamp-en.png)

If timestamping fails during signing, the file is **signed without a timestamp** and still made available; the check-in, approver and auditor pages then show a warning.

### 10.6 Email notifications

Under **General → Email**, choose **No email** (default), **Exchange Online** or **SMTP**.

**What is sent?**

- **To the submitter:** after signing or rejection, an English email with the filename, check-in time (UTC), check-in ID, approver and their comment – including a download link on success. Automatic approvals are marked as system approvals. No attachments, no anonymous links: downloading still requires signing in as the submitter.
- **To the approver address** (mailbox or distribution list): **one** message per waiting check-in, with a link to the approval page. No reminders. Leaving the address empty disables this notification. An email grants no approver permissions.

**Test:** **Send test email...** uses the current inputs, including unsaved values, without activating the configuration. “Accepted” does not mean “delivered”. Changes take effect only with **Save email settings**.

#### Exchange Online option

Exchange Online becomes selectable only after the included [`Setup-Email.ps1`](scripts/Setup-Email.ps1) script has run successfully. It sets up a sender mailbox and authorizes the signing service's managed identity **for that mailbox only** – without passwords or client secrets.

```powershell
# Once, if the module is missing (setup installs nothing automatically)
Install-Module ExchangeOnlineManagement -MinimumVersion 3.5.0 -Scope CurrentUser
az login

# Full help (English)
Get-Help .\scripts\Setup-Email.ps1 -Full

# Check first, then run
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com" -WhatIf
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com"
```

Then, under **Administration → General → Email**, click **Reload settings**, select **Exchange Online**, check the (read-only) sender, enter the approver address, test and save. Exchange permissions can take **30 minutes to two hours** to take effect.

**Setup prerequisites:** PowerShell 7.4+, Azure CLI with read permissions on the installation, **ExchangeOnlineManagement ≥ 3.5.0**, Exchange administration permissions (**Organization Management** or equivalent), Entra permissions for Graph consent (e.g. **Privileged Role Administrator**) and **`Microsoft.Resources/tags/write`** on the signing job (e.g. **Tag Contributor**). **Azure Owner/Contributor alone is not sufficient.**

<details>
<summary><b>Exchange Online: setup script details</b></summary>

**What setup grants – and only this:**

- Microsoft Graph **`User.Read.All`** to the signer's managed identity to read `id`, `displayName` and `mail` for the relevant users (tenant-wide profile-read permission that requires deliberate consent). See [Microsoft Graph: Get user](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0).
- Exchange **`Application Mail.Send`** through a management scope for the object ID of **that sender mailbox only**, including positive and – where possible – negative permission tests. No tenant-wide `Mail.Send`, no passwords, client secrets or mailbox delegation. See [Exchange Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).

**Process:**

- The script automatically discovers the subscription, resource group and managed identity through the solution tags and signing job. Without `-SubscriptionId`, the detected target must be confirmed with `Y`; if multiple installations are found, it stops and lists the targets (add `-SubscriptionId` and `-ResourceGroupName`).
- It asks for the sender and approver addresses and validates them immediately (syntax, tenant accepted domain, mailbox type). A sender domain that is not an accepted domain causes it to stop before making any changes.
- It creates a **shared mailbox** for the sender or uses an existing mailbox with exactly that address. Existing mailboxes are not converted or renamed. A shared mailbox generally needs no separate license up to 50 GB.
- The approver address is only validated and output as a suggestion; no mailboxes or permissions are changed for it.
- Before making changes, the script requires confirmation with **EMAIL** (or `-Approve`). `-WhatIf` requires sign-ins but makes no changes.
- After all checks, it publishes setup evidence in the signing job's `CodeSigningEmail*` tags. Whenever Exchange settings are saved or tested, the application checks the installation, tenant, client ID and managed identity against that evidence.
- The evidence records a point-in-time check, not continuous monitoring. Run setup again after permission changes, an identity change or if infrastructure redeployment removes the tags. Compatible objects are reused.

**Exchange organization customization:** if `(Get-OrganizationConfig).IsDehydrated` is **True**, setup stops unless `-EnableOrganizationCustomization` is specified. With this switch, an Exchange administrator consents to the one-time, tenant-wide execution of `Enable-OrganizationCustomization` (`-Approve` alone is not sufficient; `-WhatIf` does not execute it). See [Microsoft: Enable-OrganizationCustomization](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/enable-organizationcustomization).

```powershell
.\scripts\Setup-Email.ps1 -SenderAddress "codesigning@example.com" `
  -ApproverAddress "approvers@example.com" -EnableOrganizationCustomization
```

**Common setup errors:**

| Message / situation | Solution |
| --- | --- |
| Exchange session `State: Broken` (despite `TokenStatus: Active`) | Disconnect using the displayed `Disconnect-ExchangeOnline -ConnectionId '<ID>' -Confirm:$false` command, or open a new PowerShell window and rerun setup |
| Exchange commands missing despite sign-in | Activate the Exchange admin role (through PIM if necessary) and sign in again in a new window. `Connect-ExchangeOnline -CommandName` or a command prefix can also hide commands |
| Sender domain not accepted | Use an address with a tenant accepted domain |
| Resource group not found / no installation detected | Check or explicitly specify the subscription and resource group |
| Stopped after partial execution | Inspect existing mailboxes and service principal references; do not delete them. Compatible objects are reused when setup runs again. Existing unrestricted mail grants or different scopes deliberately cause setup to stop |

All errors end with exit code **1**; no changes are made before the first write attempt.

</details>

#### SMTP option

- **Server:** DNS name or IP address (without protocol or port), **Port** 1–65535.
- **Enable TLS** = mandatory **STARTTLS** with certificate validation, minimum TLS 1.2 (usually port 587 or 25). Implicit TLS/SMTPS on port 465 is not supported.
- **Without TLS**, the connection is unencrypted – intended only for a deliberately configured internal relay without a password.
- **Authentication** with a username/password requires TLS. The password is stored only in the Key Vault secret `codesigning-smtp-auth` and is never returned to the browser.
- Resolving recipient addresses also requires the Graph permission **`User.Read.All`** for the signer identity when using SMTP; this tenant-wide profile-read permission requires deliberate consent. SMTP needs neither an Exchange mailbox nor Exchange send permissions.

<details>
<summary><b>SMTP: further details</b></summary>

- An empty password field retains the saved version only if the server, port, TLS and username remain unchanged.
- The web identity may set only this one secret, and the signer identity may only read it – no access to certificate secrets or private keys ([signing infrastructure](infra/signing.bicep)). Existing installations need a separate infrastructure/RBAC update for this; a software-only update does not grant these permissions.
- Loopback, link-local, multicast and Azure platform addresses are blocked as destinations; private relays are allowed.
- Observe Azure network restrictions (e.g. port 25) and outbound firewall rules.
- Technical details: [Nodemailer SMTP](https://nodemailer.com/smtp) · [Key Vault RBAC](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide).

</details>

<details>
<summary><b>Operations, retries and evidence</b></summary>

- The recipient is the Entra user's `mail` property. If it is missing or the user has been deleted, a send failure is logged – no fallback recipient.
- Download links are constructed exclusively from `WEBSITE_HOSTNAME`.
- The signer completes signing first, followed by the time-limited email phase. Mail problems therefore do not delay signatures. The email phase also runs without an enabled certificate, but not when the signer job is fully disabled. For this, the signer must be configured to run normally on a schedule or as a coordinated [event worker](#1011-event-driven-workers-opt-in).
- Only completions **after** activation trigger notifications; nothing is sent retroactively.
- Confirmed rejections (e.g. HTTP 4xx, SMTP 4xx/5xx, missing token) are retried at most five times (after `Retry-After` or ten minutes).
- An uncertain outcome (timeout, connection loss, HTTP 5xx) is **not** retried automatically, to avoid duplicate sending. Investigate using Exchange Message Trace and the evidence under `decisions/email-notifications/<Check-in-ID>/`; test jobs are under `decisions/email-tests/<Test-ID>/`. Do not delete the evidence.
- Test jobs expire after 15 minutes if sending has not begun.
- Graph HTTP **202** means “accepted”, not “delivered”. See [Microsoft Graph: sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0).

</details>

### 10.7 Protecting audit data with WORM

The audit trail is stored permanently, but is **not tamper-proof** without a WORM policy. In the **General** tab, you can protect the `audit` container once with a **locked, immutable retention policy**:

1. Check the Azure status; if **Unconfirmed**, first select **Reload Azure WORM status**.
2. Enter the retention period in days (**1 to 146,000**; there is deliberately no default – establish your organization's retention period beforehand).
3. Enter **WORM**, select **Activate audit WORM once** and confirm the duration and irreversibility.
4. Only the **permanently locked** status confirms success.

> [!CAUTION]
> **Irreversible:** a locked policy cannot be removed or shortened, even by administrators. Protection applies to each audit record from its **creation time** – older data may therefore already have reached the end of its retention period.

[![Audit WORM and cost analysis link](docs/images/configuration-general-en.png)](docs/images/configuration-general-en.png)

<details>
<summary><b>Further notes on WORM and cost analysis</b></summary>

- Other containers and signing are not changed. The application never deletes audit data automatically and can continue writing new audit files.
- An existing, unlocked policy can only be locked with its current duration.
- Restarts, updates and repeat installations retain the WORM status; it is never enabled automatically.
- The web identity needs a management role scoped to the audit container. Existing installations require a separate infrastructure/role update.
- If an error is unclear, reload the status and do not assume the change was reversed.
- The 30 days in the screenshot are only a synthetic example.
- Details: [Immutable blob storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview).
- **Open cost analysis in Azure portal** opens cost analysis for this exact resource group (depending on your Azure permissions).

</details>

### 10.8 Customizing branding

By default, the application displays a white background and the included Yeti icon. You can set custom images during installation (`-BackgroundImagePath`, `-LogoIconPath`) or **afterwards without reinstalling**:

```powershell
az login
. .\scripts\Azure-ResourceNames.ps1
. .\scripts\Codesigning-Branding.ps1
$subscription = "<Subscription-GUID>"
$rg = "RG-Codesigning"
$group = az group show -n $rg --subscription $subscription -o json | ConvertFrom-Json -AsHashtable
if ($LASTEXITCODE -ne 0) { throw "Could not read resource group." }
$suffix = $group.tags.CodeSigningOwner -replace '^codesigning-', ''
$base = if ($group.tags.ContainsKey('CodeSigningBaseName')) { $group.tags.CodeSigningBaseName } else { '' }
$names = Get-AzureResourceNames -Suffix $suffix -BaseName $base
Set-CodesigningBranding -SubscriptionId $subscription -WebAppName $names.App `
  -BackgroundImagePath "C:\Branding\neuer-hintergrund.jpg" `
  -LogoIconPath "C:\Branding\neues-logo.png"
```

- One parameter is enough; the other image stays unchanged. `-WhatIf` checks without uploading.
- Supported: **PNG, JPEG, WebP up to 5 MiB each** (no SVG, HTML or URLs).
- Requires web app management permissions, including Kudu/publishing access (without publishing passwords).
- Images are stored in `/home/data/codesigning-branding` and survive updates and restarts. Reload the page afterwards.

### 10.9 Keeping scanners up to date

In the **Analysis** tab, **PSScriptAnalyzer, Semgrep and Gitleaks** each show their confirmed installed version.

1. Select **Check for updates** – the latest stable vendor version is displayed.
2. If it is newer, **Update** appears. The confirmation dialog explains Azure build and storage costs.
3. The application builds a separate image, tests all three scanners as an unprivileged user and activates it only after a successful build. The new version is considered confirmed only after the new worker runs successfully.

Good to know:

- Already submitted files and existing reports retain their original scanner versions; old scanners remain in the image.
- During activation, new check-ins may briefly be blocked with an explanatory error message.
- The operation is audited and resumes after a web app restart. **Reload installed versions and update status** only refreshes status and progress – **Check for updates** searches for new versions.
- An unconfirmed build start is not retried automatically. If the status is unclear, first inspect the build and worker in the Azure portal; then use **Release operation after checking Azure** (available only if the previous image is confirmed unchanged).

> [!IMPORTANT]
> - For existing installations, first update **signer, web and analysis worker together** using the current installation package ([Update](#12-update)).
> - **Never** run scanner updates and regular installation/application updates **in parallel**. Do not delete scanner images that are active or needed for recovery.

<details>
<summary><b>One-time step: grant scanner update permissions</b></summary>

Version checks need no additional permissions. However, **Update** remains disabled until an administrator deliberately deploys the [infra/scanner-updates.bicep](infra/scanner-updates.bicep) template – it is **not installed automatically**.

The template creates two custom roles and assigns them to the web app's system identity: build permissions scoped to its own registry and read/write permissions scoped to the analysis job. There is no Contributor role on the resource group and no additional signer permissions. A build permission could, in principle, create arbitrary images in this registry; the application restricts itself to fixed scanner build recipes.

Replace the placeholders with your resource names and run from the extracted installation package:

```powershell
az deployment group create `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\scanner-updates.bicep" `
  --parameters appName="<Web-App>" registryName="<Registry>" analysisJobName="<Analysis-Job>"
```

After RBAC propagation, reload the scanner status. Missing or unconfirmed permissions do not enable updates. The template grants no permission to start the signing job and changes no other settings.

</details>

### 10.10 Setting up operational logging (optional)

The **Operational logs** tab shows technical events from web, analysis, signing service and scanner updates – useful for troubleshooting. It is read-only and replaces **neither the audit trail nor proof of delivery**.

| Filter | Options |
| --- | --- |
| Time range | up to seven days |
| Component, severity | selection takes effect immediately |
| GUID | operation/submission GUID, run ID or email request ID |

The latest 200 events are displayed, sorted by event time. **Refresh logs** loads new entries; new logs appear after a delay of a few minutes.

**What is logged:** check-in, analysis job, scanner and AI steps with duration and finding count, decisions, and every signing step (certificate selection, validation, signing, verification, final audit). The **operation GUID** connects all components of a check-in; every worker run also has a **run ID**. Email events include a **request ID** for correlation with Exchange/SMTP. Source code, filenames, email addresses, tokens and raw error messages are **not** logged.

<details>
<summary><b>Setup (Log Analytics)</b></summary>

Prerequisite: web, signer and analysis worker are all up to date. The [infra/operational-logging.bicep](infra/operational-logging.bicep) template creates a dedicated Log Analytics workspace (pay-as-you-go, 30-day retention) and forwards web app and Container Apps environment logs to it.

> [!NOTE]
> Data ingestion and retention incur **ongoing Azure costs without a fixed cap**. Setup therefore requires separate cost approval.

```powershell
# 1. Review the plan
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\operational-logging.bicep" `
  --parameters owner="<CodeSigningOwner>" workspaceName="<Workspace>" appName="<Web-App>" environmentName="<Container-Apps-Environment>"

# 2. Deploy
$deployment = az deployment group create `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\operational-logging.bicep" `
  --parameters owner="<CodeSigningOwner>" workspaceName="<Workspace>" appName="<Web-App>" environmentName="<Container-Apps-Environment>" `
  --output json | ConvertFrom-Json

# 3. Configure the workspace in the web app
az webapp config appsettings set `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" --name "<Web-App>" `
  --settings "AZURE_LOG_ANALYTICS_WORKSPACE_ID=$($deployment.properties.outputs.workspaceCustomerId.value)" --output none
```

- In a standard installation, the web system identity receives read permissions through its existing **Reader** role on the resource group; the template grants no new roles. For different installations, add only the necessary workspace read permissions (do not confuse this with the sign-in identity).
- The Container Apps environment must use `appLogsConfiguration.destination: azure-monitor` (as in the included template).
- HTTP/authentication logs with potentially sensitive URLs are not enabled. The view does not execute arbitrary KQL queries.
- Afterwards, start web and workers once, wait briefly and open **Administration → Operational logs**.

</details>

### 10.11 Event-driven workers (opt-in)

By default, analysis and signing jobs start **every minute**. Under **Administration → General → Worker start mode**, you can change the scheduled interval or switch both together to **Azure Storage Queues / Container Apps Event Jobs**: workers then start only when work is actually pending.

| | Scheduled (default) | Event-driven (opt-in) |
| --- | --- | --- |
| Worker starts | every **60 or 120 seconds**, default 60 s | only when jobs are in the queue (polling interval 60 s) |
| Idle | up to 86,400 scheduled starts per 30 days at 60 s (two jobs) | no starts |
| Setup | 60 s schedule configured automatically; changes through the web interface after granting permissions | one-time permission grant, then coordinated switching through the web interface |

This does not reduce fixed costs (web app, registry, etc.); actual savings depend on utilization and Consumption free allowances.

> [!IMPORTANT]
> Installation and regular updates **do not switch operating modes automatically** and retain existing triggers. The web interface coordinates the switch only after explicitly saving. Queue messages grant **no** signing authorization – hash, analysis, approval, certificate and audit checks still apply.

#### Using the web interface

Prerequisites: web app, analysis and signer are all up to date ([Update](#12-update)); administration and asynchronous analysis are enabled, and the web app uses **Always On**. The one-time permission grant described below must be in place.

1. Open **Administration → General → Worker start mode**.
2. Select one of the two radio buttons:
   - **Scheduler:** select **60 seconds** or **120 seconds** using the vertically arranged radio buttons to the right. Azure schedules support whole minutes only; 30 or 90 seconds are not possible. The shared interval applies to both enabled workers; actual start times may vary due to container startup and running jobs.
   - **Event-driven:** interval selection is disabled. Azure checks the queues every **60 seconds**; this is not an immediate push start.
   The confirmed configuration is already selected when loading, even if changes are disabled because prerequisites are missing. The small **i button** next to each mode opens an explanatory popup; **Close** or **Esc** closes it.
3. Select **Save** and confirm the dialog with **Save and apply**. The operation can incur Azure costs.
4. Follow the progress indicator until the saved Azure configuration is confirmed. **Refresh status** updates the display; the operation continues after closing the page and resumes after a normal web app restart.
5. After initial activation, verify a new check-in, approval and rejection, plus an email test including the audit trail. Also check empty queues, outbox recovery and, if applicable, a scanner verification run. Save confirmation checks the **configuration**, not actual signature processing or email delivery.

While applying changes, the application pauses new writes and worker starts, waits for running web requests and workers, and sets up the private outbox, predefined queues and data-access permissions as needed. It then switches triggers and worker configuration and reads them back from Azure. **Running workers are not terminated; no web app restart is required.** Images, scanner versions, identities, secret references and other settings are retained. A disabled signer stays disabled.

If an error occurs or the Azure outcome is unclear, first **Refresh status** and inspect the cause or Azure configuration; do not blindly save again. A blocked operation continues to pause writes. After investigation, saving the same target again resumes the operation; **Scheduler** can be selected as a controlled way back. Scanner updates and worker mode changes cannot be started together; do not run external installation/application updates in parallel either.

**Returning to a schedule:** select **Scheduler**, 60 or 120 seconds and **Save** again. The already enabled outbox/queue protocol stays enabled; the workers now process the same jobs on the selected schedule. Do not delete the outbox, queues or evidence, and do not manually reset environment variables for this.

**Scanner updates in event mode** additionally need the separately approved option `enableEventVerification=true` in [infra/scanner-updates.bicep](infra/scanner-updates.bicep). The worker setting does not automatically grant this permission to start the analysis verification run.

> [!WARNING]
> Optional web-based management needs `Microsoft.App/jobs/write` on **both** jobs. This Azure permission is **not limited to triggers**; it allows changes to entire job templates. A compromised web identity could therefore run code with the privileged signer identity. Granting it weakens the default separation of management access to the signer and must be explicitly approved. Without this grant, the manual alternative described below remains available.

<details>
<summary><b>One-time permission grant for the web interface</b></summary>

[infra/worker-administration.bicep](infra/worker-administration.bicep) grants the web identity the required management permissions on both existing jobs and the necessary container/queue resources in the existing storage account. Delegated role assignment is restricted to three data roles and predefined combinations of the existing web/analysis/signer identities, but applies across the storage account, not only to the eight role assignments intended by the application. Neither Contributor/Owner, access to storage keys nor explicit permission to start the signer is granted.

Using an Azure account allowed to create roles and role assignments, first **review what-if**, then explicitly approve the security implications:

```powershell
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\worker-administration.bicep" `
  --parameters appName="<Web-App>" storageName="<Storage>" `
    analysisJobName="<Analysis-Job>" signingJobName="<Signer-Job>" `
    analysisIdentityName="<Analysis-Identity>" signingIdentityName="<Signer-Identity>"
```

After approval, run the same command with **`create` instead of `what-if`** and wait for RBAC propagation. The template creates permissions only; it does not yet create an outbox/queues or change triggers. This happens only through **Save and apply** in the web interface. Missing permissions are displayed as errors or block the change; use **Refresh status** afterwards.

This template is **not run automatically** by installation or updates. Technical details and recovery guidance are in [DEVELOPER.md](DEVELOPER.md#worker-settings-in-administration--general).

</details>

<details>
<summary><b>How it works</b></summary>

- Before every business change, the web app stores a durable job in the private `worker-events` container (outbox) and only then publishes the queue message. The web app (`Always On`) recovers lost messages every **five minutes**.
- Queues: `code-analysis` (analysis), `code-signing` (signer) and `code-signing-poison` (poison queue). After five unsuccessful attempts, technical failures end up in the poison queue and under `worker-events/quarantine/`.
- Signer jobs use leases; duplicates do not trigger a second action. **Uncertain mail sending is never retried blindly.**
- Existing jobs are adopted on initial activation. Manual activation uses the marker `worker-events/bootstrap/completed`; web-based switching uses an operation-specific marker under `worker-events/bootstrap/<Operation-ID>/completed`. Both confirm adoption, not processing.
- Event rules: `minExecutions: 0`, `maxExecutions: 1`, polling interval 60 s, `queueLength: '1'`, `queueLengthStrategy: 'visibleonly'`. KEDA continues polling the queue – it is not a pure push trigger.

</details>

<details>
<summary><b>Manual alternative: infrastructure and permissions without web management rights</b></summary>

[infra/worker-events.bicep](infra/worker-events.bicep) adds only the outbox container, the two signer queues and narrowly scoped data roles to the existing storage account. This alternative grants the web app no management permissions on job templates; triggers and configuration are then switched manually:

| Identity | New permissions |
| --- | --- |
| Web | Blob Data Contributor only on `worker-events`; Queue Data Message Sender only on `code-analysis` and `code-signing` |
| Analysis | Blob Data Contributor only on `worker-events`; Queue Data Message Sender only on `code-signing` |
| Signer | Blob Data Contributor only on `worker-events`; Queue Data Contributor only on `code-signing` and `code-signing-poison` |

This template gives neither web nor analysis write access to signing decisions or private keys, nor permission to start the signer. Review what-if first, then deploy after explicit approval:

```powershell
az deployment group what-if `
  --subscription "<Subscription-GUID>" --resource-group "RG-Codesigning" `
  --template-file ".\infra\worker-events.bicep" `
  --parameters storageName="<Storage>" appName="<Web-App>" `
    analysisIdentityName="<Analysis-Identity>" signingIdentityName="<Signer-Identity>"
```

</details>

<details>
<summary><b>Manual alternative: switching an existing installation step by step</b></summary>

Use only when **not switching through the web interface**. Do not run both approaches in parallel.

1. **Prepare:** pause new check-ins and approvals; let running executions finish. Update all three components together – still **without** changing triggers. Back up image digests, scanner evidence, configuration, identities and role assignments.
2. **Infrastructure:** deploy the approved outbox/queue infrastructure and wait for RBAC propagation. Web app: `ANALYSIS_QUEUE=code-analysis` and `SIGNING_QUEUE=code-signing`; both workers: `SIGNING_QUEUE=code-signing`.
3. **Enable:** set `WORKER_EVENT_TRIGGERS=true` in web first, then analysis and signer; keep schedules for now. Check migration markers and the outbox. A new check-in, a manual approval **and** a rejection, the approval notification and an email test must all work, including the audit trail – otherwise do not continue.
4. **Switch triggers:** only now switch both jobs to the event rules. The templates [infra/analysis.bicep](infra/analysis.bicep) and [infra/signing.bicep](infra/signing.bicep) provide the `eventDriven` parameter, disabled by default. **Do not redeploy existing jobs without reviewing the configuration:** a reviewed configuration patch must preserve images, scanner versions, tags, registry/Key Vault bindings and all other settings.
5. **Scanner updates in event mode:** separately approve `enableEventVerification=true` in [infra/scanner-updates.bicep](infra/scanner-updates.bicep) as well. This adds `Microsoft.App/jobs/start/action` to the role assigned only to the analysis job; without this permission, scanner updates stay blocked.
6. **Verify:** test an empty queue over several intervals, recovery after a simulated enqueue failure, real jobs and a scanner verification run.

**Manual rollback:** for an exclusively manual activation without a saved web activation, first switch both jobs back to schedules, then set `WORKER_EVENT_TRIGGERS=false` in analysis and signer, and finally in web. Only then deploy older software if necessary. If the protocol has already been enabled through the web interface, the environment variable alone is not enough: the saved protocol status remains active. Use the web interface for a normal mode change in that case; a complete rollback for older software requires a separately reviewed migration plan. Do not delete the outbox, queues or evidence.

</details>

## 11. Verifying signatures

**PowerShell** – the file contains an Authenticode signature. The issuing CA must be trusted on the target system:

```powershell
Get-AuthenticodeSignature .\script.signed.ps1
Get-AuthenticodeSignature .\Example.signed.psm1
Get-AuthenticodeSignature .\Example.signed.psd1
```

**Test module:** [CodeSigningExample.psm1](examples/CodeSigningExample/CodeSigningExample.psm1) and its [manifest](examples/CodeSigningExample/CodeSigningExample.psd1) provide a harmless greeting function. Submit both files separately for assessment and signing. To import the signed downloads, place them together under their original filenames (`CodeSigningExample.psm1` and `CodeSigningExample.psd1`); renaming does not change the signed contents.

From the repository root, try the unsigned example:

```powershell
Import-Module .\examples\CodeSigningExample\CodeSigningExample.psd1 -Force
Get-CodeSigningGreeting -Name 'Ada'
```

Expected output: `Hello, Ada!`. The local `test:pssa` and `test:signing` tests also check this example, including signed-module import and tamper rejection, using an ephemeral test certificate without TSA or trust-store changes.

**Python, Java, JavaScript** – verify the original file and signature file using the certificate's SHA-256 fingerprint. Obtain the fingerprint from the administrator through a trusted channel – **do not** take it from the signature file:

```powershell
node .\scripts\verify-detached.mjs .\tool.py .\tool.py.sig.json <CERTIFICATE-SHA256>
```

Exit code `0` and `Signature valid …` mean the file is unchanged and signed by the specified certificate (including timestamp information or `No time stamp …`). Even a changed line ending invalidates the signature (`Invalid signature: file, signature or certificate do not match.`).

## 12. Update

The application version keeps the format `<major>.<minor>.<YYYYMMDD><counter>`. Builds from `main` have no suffix (for example `1.0.2026120401`); all other branches append the branch name (`1.0.2026120401-dev` on `dev`). Characters unsuitable for image tags become hyphens, so `feature/ui` becomes `feature-ui`. The displayed version, installation package and worker image tags use this branch-aware version; the npm package version is separate.

Development takes place on `dev`. Changes reach protected `main` only through a manually merged `dev` -> `main` pull request after successful CI and source-branch checks; direct pushes, force pushes and deletion are blocked, including for administrators. A second person's approval is not mandatory. See [DEVELOPER.md](DEVELOPER.md#versions-hook-and-installation-package) for the local hooks, build metadata and source-archive instructions.

Successful `main` CI builds publish a [GitHub Release](https://github.com/Kili69/automated-codesigning/releases) tagged `v<application-version>` with `automated-codesigning-<application-version>-installation.zip`. It contains the complete, verified installation package, including the prebuilt web application and production dependencies. GitHub's automatic **Source code** ZIP is not an installation package. Development and PR builds do not publish stable releases. If an automatic run does not start, manually run `CI` on `main`; existing published releases are not overwritten.

1. Download the **installation ZIP asset** for the desired release and extract it into a **new** folder (not over an existing package).
2. Let ongoing analyses finish and do not submit files during the update.
3. Run from the folder containing `package-manifest.json`:

```powershell
az login
$update = ".\scripts\Update-Azure.ps1"
& $update -WhatIf                                  # Show the plan
& $update                                          # Update all components
& $update -Components Web                          # Web application only
& $update -ResourceGroupName "<RG-Name>"           # Resource group other than RG-Codesigning
```

The update proceeds as follows:

1. Tools, sign-in and installation are checked; the package is verified against `package-manifest.json`.
2. After confirmation (`UPDATE`, or `-Approve` for unattended runs), worker images are built in Azure and deployed with the prebuilt web ZIP in the fixed order **Signer → Web → Analysis**. No npm, Node.js, build or source-code tests run locally.
3. Every stage is checked (job test runs, web application readiness). Event-driven jobs receive a one-off verification run with the template unchanged so that an empty queue does not block verification – waiting jobs may be processed normally during this run. **If a check fails, the previous image or package is restored automatically**; stages that have already updated successfully remain in place.

Infrastructure, identities, roles, groups, images, settings and data remain unchanged. Active scanner versions and their previous installations are retained; updates do not downgrade scanners. Triggers (scheduled or event-driven) stay as they are. Do not run an update in parallel with a [scanner update](#109-keeping-scanners-up-to-date). The analysis job receives a runtime limit of 3,600 seconds; use `-JobTimeoutMinutes 60` when verifying large analyses.

Additional parameters: `-SubscriptionId`, `-ResourceGroupName`, `-JobTimeoutMinutes`, `-WebTimeoutMinutes`, `-BuildImagesOnly`. `-SkipTests` applies only when running directly from the source repository; hash checks always run in package mode.

## 13. Troubleshooting

### Quick diagnostics

```powershell
$rg = "RG-Codesigning"; $app = "<Web-App-Name from installation output>"
Invoke-RestMethod "https://$app.azurewebsites.net/readyz"
az containerapp job execution list -g $rg -n "<Analysis-Job-Name>" --query "[0:5].{name:name,status:properties.status,start:properties.startTime}" -o table
az containerapp job execution list -g $rg -n "<Signing-Job-Name>" --query "[0:5].{name:name,status:properties.status,start:properties.startTime}" -o table
az webapp log tail -g $rg -n $app
```

`/readyz` returns HTTP 200 with `"status":"pilot_ready"` when sign-in, group checks, Storage, Foundry, administration and approval storage are ready. `checks.staticScanners` and `checks.signing` are deliberately `false` there because these tasks run in the jobs.

### Installation and updates

| Symptom | Cause | Solution |
| --- | --- | --- |
| Installer stops due to a network conflict | Address range overlaps a VNet | Choose a different `-NetworkCidr` |
| Installer finds no model | Model unavailable in the region or quota missing | Choose another region or request a quota increase |
| `ServiceModelDeprecating` in the ARM preview | Model version deprecated | Choose a current version (e.g. `gpt-4.1` `2025-04-14`) |
| `InternalSubscriptionIsOverQuotaForSku` for `Microsoft.Web/serverFarms` | No App Service quota (B1) in the region | Request quota (https://aka.ms/antquotahelp) or another region with `-Location` |
| “Installation package is outdated” | Package is next to a source repository with a different version | Extract the release ZIP again into a separate folder; see [DEVELOPER.md](DEVELOPER.md#infrastructure-and-release-engineering) |
| “Installation package changed after packaging” | Package file changed or missing | Download the ZIP again and extract into a new folder |
| `Update-Azure.ps1` restores an image | New version failed the startup check | Inspect job logs in Azure Monitor, fix the error and run again |

### Sign-in and permissions

| Symptom | Cause | Solution |
| --- | --- | --- |
| Sign-in loop, HTTP 401.78 | Entra app lacks ID tokens for the hybrid flow | Rerun the installer; `enableIdTokenIssuance=true` must be set |
| HTTP 403 after sign-in | User belongs to no authorized group | Check group membership; takes up to 30 s plus Graph propagation delay |
| Users see no functionality after a new installation | No role groups assigned yet | Assign groups under **Administration → Groups** |
| HTTP 503 on pages or `/readyz` | Graph, ARM, Storage or Foundry check failed | Inspect `/readyz`; check Graph permissions, Reader role, private endpoints and model deployment; wait a few minutes after restarting |
| HTTP 409 in Administration or Approval | Another person changed the data in the meantime | **Reload groups** or reopen the check-in |

### Analysis

| Symptom | Cause | Solution |
| --- | --- | --- |
| Status stays “Not started” | Analysis not enabled or job not running | Check `ASYNC_POWERSHELL_ANALYSIS=true`; inspect `job-pssa-*` executions |
| “Analysis failed” during AI analysis | Foundry unreachable, time limit or invalid model response | Inspect the error text in the auditor report; small scripts can be approved through the warning dialog, large scripts cannot |
| HTTP 429; large check-in missing from approvals | Model request or token limit reached | Update the analysis worker; increase model capacity under **Administration → Analysis** (additional cost); resubmit the file |
| HTTP 400 “AI limit: 24000 characters” during check-in | Older version with a whole-file limit | Update all components |
| Messages in `code-analysis-poison` | Job failed five times | Error details are in the message; fix the cause and resubmit the file |
| “Unconfirmed” status (`UNCERTAIN`) | Evidence missing or changed | Check the GUID's audit trail; do not upload again, investigate the cause |

### Signing and certificates

| Symptom | Cause | Solution |
| --- | --- | --- |
| “Signing failed” | No valid certificate, vault or permissions issue; disabled or deleted certificate | Check the certificate in Administration (enabled, valid, code-signing EKU); inspect `job-signing-*` executions |
| “linked certificate … has expired” | Requestor group's certificate expired | Provide a new certificate, assign it to the group and resubmit the file |
| “linked to different certificates” | User belongs to multiple requestor groups with different certificates | Make assignments consistent or correct memberships |
| Certificate import returns HTTP 503 | Vault, OpenSSL, lock or audit failed | Reload the certificate list – the certificate may already have been created in a disabled state; do not blindly import again |
| “Certificate lock … HTTP 409” | Conflict in configuration storage | Update the application; do not manually delete lock files |
| “Timestamp server not saved” | Incorrect URL, server unreachable or not an RFC 3161 service | Check the URL (usually `http://…`) |
| “Timestamp failed” warning | Signing job cannot reach the timestamp server | File is signed without a timestamp; check outbound access and resubmit if needed |
| Changing automatic signing returns HTTP 503 | Initialization marker conflict in configuration storage | Update the web app |
| Download stays disabled | Signing incomplete or submission belongs to someone else | Wait for the status; only the submitter may download |
| `verify-detached.mjs` reports an invalid signature | File changed (e.g. line endings) or incorrect fingerprint | Download the unchanged original file; confirm the fingerprint with the administrator |

### Operations and maintenance

| Symptom | Cause | Solution |
| --- | --- | --- |
| Scanner **Update** button missing or disabled | Scanner update permissions not granted or not yet propagated | [Grant permissions](#109-keeping-scanners-up-to-date), then refresh status |
| Scanner update failed or unclear | Build or verification run unconfirmed | Search **Operational logs** for the operation ID from the message and correlate the ACR build using its build ID; inspect build and worker in the Azure portal |
| New check-ins temporarily blocked | Scanner image activation in progress | Wait for activation |
| Operational logs report missing setup | No Log Analytics workspace configured | Set up [10.10](#1010-setting-up-operational-logging-optional) |
| Operational logs empty despite activity | Forwarding delay in Azure | Wait a few minutes, then **Refresh logs** |
| Email outcome unclear | Transport response ambiguous; no blind resend | Check the request ID from operational logs in the Exchange/SMTP trace |
| Jobs in `code-signing-poison` (event mode) | Five failed processing attempts | Investigate the cause (mail server trace if necessary), then requeue |

## 14. Security and limitations

- Uploaded code is **never executed**. Scanners and AI operate purely statically; the assessment is **not a security guarantee** and does not replace human review.
- Storage and Key Vault are accessible only privately. The web application and Foundry are publicly reachable but fully protected by Entra sign-in.
- Private keys are non-exportable; signatures are created only in Key Vault.
- MFA or phishing-resistant authentication is enforced through Entra policies (Conditional Access) – the application does not enable it itself.
- Audit data is permanent but **not tamper-proof** without a locked WORM policy.
- Without a timestamp, a signature is verifiable only until the certificate expires. For Python, Java and JavaScript, the verification script checks the timestamp's association with the signature, not the timestamp authority's trust chain. No revocation check (CRL/OCSP) is performed.
- Signing uses RSA (`RS256` or Authenticode with SHA-256) – this is **not quantum-safe**. The solution is prepared for a future switch to post-quantum algorithms such as ML-DSA once Azure Key Vault (and, for PowerShell, Windows Authenticode) supports them. Details: [DEVELOPER.md](DEVELOPER.md#rfc-3161-and-algorithm-agility).
- A requestor can also be an approver; the **four-eyes principle is not technically enforced** (see [section 5](#5-when-signing-is-automatic--and-when-approval-is-required)).
- In optional event mode, queue messages grant no signing authorization; every signing operation is still checked against hash, analysis, approval, certificate and audit.
- Optional operational logs contain no source code, filenames, addresses or tokens and replace neither the audit trail nor proof of delivery. An accepted email is **not proof of delivery**.
- Failed installations are not rolled back automatically.

## 15. Further documentation

- [DEVELOPER.md](DEVELOPER.md) – developer handbook (English): architecture, data flows, interfaces, security, operations and tests
- [Code reference](docs/CODE-MAP.md) – responsibilities and relationships of all source code, script, infrastructure and test files (English)
- [CHANGELOG.md](CHANGELOG.md) – version history
