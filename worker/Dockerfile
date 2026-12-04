FROM node:24-bookworm-slim AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM mcr.microsoft.com/powershell:7.4-debian-12
WORKDIR /app
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json LICENSE NOTICE ./
COPY dist ./dist
COPY worker/powershell ./worker/powershell
COPY worker/gitleaks ./worker/gitleaks
COPY worker/semgrep ./worker/semgrep
COPY worker/scanners ./worker/scanners
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir -r worker/semgrep/requirements.txt \
    && rm -rf /var/lib/apt/lists/*
ENV PATH="/opt/semgrep/bin:${PATH}"
RUN node worker/gitleaks/install.mjs
RUN node worker/scanners/archive.mjs
RUN pwsh -NoLogo -NoProfile -NonInteractive -Command \
    '$ErrorActionPreference="Stop"; $r=Import-PowerShellDataFile /app/worker/powershell/requirements.psd1; Save-Module -Name PSScriptAnalyzer -RequiredVersion $r.PSScriptAnalyzer -Repository PSGallery -Path /usr/local/share/powershell/Modules -Force; Import-Module PSScriptAnalyzer -RequiredVersion $r.PSScriptAnalyzer'
RUN groupadd -g 10001 analyzer && useradd -u 10001 -g analyzer -m analyzer
ENV HOME=/home/analyzer
USER 10001:10001
RUN node dist/src/analysis/scanner-health.js
ENTRYPOINT ["node", "dist/src/analysis/main.js"]
