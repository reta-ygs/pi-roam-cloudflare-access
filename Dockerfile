FROM --platform=$BUILDPLATFORM docker.io/library/node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS dependencies
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --omit=peer --no-audit --no-fund && test -s node_modules/jose/LICENSE.md

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS installer
WORKDIR /build
COPY install.go .
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /install install.go

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/reta-ygs/pi-roam-cloudflare-access" \
      org.opencontainers.image.licenses="MIT AND BSD-3-Clause"
COPY --from=installer /install /install
COPY --from=installer /usr/local/go/LICENSE /licenses/Go.txt
COPY --from=dependencies /build/node_modules/jose /plugin/node_modules/jose
COPY plugin.json plugin.ts access.ts server.ts package.json LICENSE README.md /plugin/
USER 1000:1000
ENTRYPOINT ["/install"]
