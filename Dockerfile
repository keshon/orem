ARG CADDY_VERSION=2.11.9
FROM caddy:${CADDY_VERSION}-builder-alpine AS builder
ARG CADDY_VERSION
ARG FORWARDPROXY_REF=e747854e78743dba85c039b38ed185fb11d93667
COPY caddy /src/caddy
RUN xcaddy build v${CADDY_VERSION} \
    --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@${FORWARDPROXY_REF} \
    --with github.com/keshon/orem/caddy=/src/caddy

FROM golang:1.26-alpine AS auth-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/authorizer ./cmd/authorizer
COPY apps/internal/stackstate ./internal/stackstate
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
RUN CGO_ENABLED=0 go build -trimpath -o /naive-auth ./cmd/authorizer

FROM alpine:3.24 AS auth
LABEL org.opencontainers.image.source="https://github.com/keshon/orem"
COPY --from=auth-builder /naive-auth /usr/local/bin/naive-auth
COPY LICENSE README.md /usr/local/share/licenses/orem/
ENTRYPOINT ["/usr/local/bin/naive-auth"]

FROM golang:1.26-alpine AS node-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/node ./cmd/node
COPY apps/internal/relay ./internal/relay
COPY apps/internal/gateway ./internal/gateway
COPY apps/internal/links ./internal/links
COPY apps/internal/nodes ./internal/nodes
COPY apps/internal/nodeinstall ./internal/nodeinstall
COPY apps/internal/ingress ./internal/ingress
COPY apps/internal/alerts ./internal/alerts
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
COPY apps/internal/agent ./internal/agent
COPY apps/internal/exitnode ./internal/exitnode
COPY apps/internal/engines ./internal/engines
COPY apps/internal/certificates ./internal/certificates
COPY apps/internal/telemetry ./internal/telemetry
COPY apps/internal/stackstate ./internal/stackstate
COPY apps/internal/transport ./internal/transport
ARG OREM_VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=${OREM_VERSION}" -o /orem-node ./cmd/node

FROM ghcr.io/sagernet/sing-box:v1.14.5 AS uot-binary
FROM ghcr.io/xtls/xray-core:26.11.9 AS xray-binary
FROM tobyxdd/hysteria:v2.14.0 AS hysteria-binary

FROM alpine:3.24 AS route-relay
LABEL org.opencontainers.image.source="https://github.com/keshon/orem"
RUN apk add --no-cache ca-certificates
COPY --from=node-builder /orem-node /usr/local/bin/route-relay
COPY --from=builder /usr/bin/caddy /usr/local/share/orem/orem-caddy
COPY --from=auth-builder /naive-auth /usr/local/share/orem/orem-auth
COPY --from=uot-binary /usr/local/bin/sing-box /usr/local/share/orem/orem-uot
COPY --from=xray-binary /usr/local/bin/xray /usr/local/share/orem/orem-xray
COPY --from=hysteria-binary /usr/local/bin/hysteria /usr/local/share/orem/orem-hysteria
COPY deploy/exit/caddy/connect.caddy deploy/exit/managed/egress.json /usr/local/share/orem/
COPY LICENSE README.md /usr/local/share/licenses/orem/
ENTRYPOINT ["/usr/local/bin/route-relay"]

FROM golang:1.26-alpine AS ctl-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/ctl ./cmd/ctl
COPY apps/internal/stackstate ./internal/stackstate
COPY apps/internal/profiles ./internal/profiles
COPY apps/internal/controller ./internal/controller
COPY apps/internal/deployment ./internal/deployment
COPY apps/internal/gateway ./internal/gateway
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
COPY apps/internal/alerts ./internal/alerts
RUN CGO_ENABLED=0 go build -trimpath -o /oremctl ./cmd/ctl

FROM alpine:3.24 AS ctl
COPY --from=ctl-builder /oremctl /usr/local/bin/oremctl
COPY LICENSE README.md /usr/local/share/licenses/orem/
ENTRYPOINT ["/usr/local/bin/oremctl"]

FROM golang:1.26-alpine AS panel-builder
WORKDIR /src
COPY apps/go.mod ./
COPY apps/cmd/panel ./cmd/panel
COPY apps/internal/panel ./internal/panel
COPY apps/internal/stackstate ./internal/stackstate
COPY apps/internal/health ./internal/health
COPY apps/internal/profiles ./internal/profiles
COPY apps/internal/controller ./internal/controller
COPY apps/internal/enrollment ./internal/enrollment
COPY apps/internal/nodepolicy ./internal/nodepolicy
COPY apps/internal/nodes ./internal/nodes
COPY apps/internal/links ./internal/links
COPY apps/internal/telemetry ./internal/telemetry
RUN CGO_ENABLED=0 go build -trimpath -o /naive-panel ./cmd/panel

FROM alpine:3.24 AS panel
LABEL org.opencontainers.image.source="https://github.com/keshon/orem"
RUN apk add --no-cache ca-certificates
WORKDIR /stack
COPY --from=panel-builder /naive-panel /usr/local/bin/naive-panel
COPY --from=uot-binary /usr/local/bin/sing-box /usr/local/bin/orem-probe
COPY --from=ctl-builder /oremctl /usr/local/bin/oremctl
COPY ctl ./ctl
COPY LICENSE README.md /usr/local/share/licenses/orem/
ENTRYPOINT ["/usr/local/bin/naive-panel"]

FROM alpine:3.24 AS exit-node
RUN apk add --no-cache ca-certificates
COPY --from=node-builder /orem-node /usr/local/bin/orem-node
COPY LICENSE README.md /usr/local/share/licenses/exit-node/
ENTRYPOINT ["/usr/local/bin/orem-node", "exit"]

FROM caddy:${CADDY_VERSION}-alpine
LABEL org.opencontainers.image.source="https://github.com/keshon/orem"
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY LICENSE README.md /usr/local/share/licenses/orem/
