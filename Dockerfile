# Multi-stage build: static Go binary on distroless (no shell, non-root).

FROM golang:1.26.2-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags "-s -w -X github.com/fzoli/acme-middleware/internal/app.Version=${VERSION}" \
    -o /out/acme-middleware ./cmd/acme-middleware

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/acme-middleware /usr/local/bin/acme-middleware
# 8080: ACME server + POST /cert. 8081: /metrics, /healthz (keep it internal).
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/acme-middleware"]
CMD ["serve"]
