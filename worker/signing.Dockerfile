FROM node:24-bookworm-slim AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM mcr.microsoft.com/powershell:7.4-debian-12 AS runtime
WORKDIR /app
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json LICENSE NOTICE ./
COPY dist/src ./dist/src
COPY worker/signing ./worker/signing
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists
RUN pwsh -NoLogo -NoProfile -NonInteractive -Command \
    '$ErrorActionPreference="Stop"; Save-Module OpenAuthenticode -RequiredVersion 0.6.3 -Repository PSGallery -Path /usr/local/share/powershell/Modules -Force; Import-Module OpenAuthenticode -RequiredVersion 0.6.3'
RUN groupadd -g 10002 signer && useradd -u 10002 -g signer -m signer
ENV HOME=/home/signer
USER 10002:10002
ENTRYPOINT ["node", "dist/src/signing/main.js"]

FROM runtime AS validation
COPY test/authenticode.test.ps1 ./test/authenticode.test.ps1
COPY dist/test/verify-authenticode.js ./dist/test/verify-authenticode.js
RUN pwsh -NoLogo -NoProfile -NonInteractive -File test/authenticode.test.ps1 \
    && touch /tmp/signing-validated

FROM runtime AS final
COPY --from=validation /tmp/signing-validated ./signing-validated
