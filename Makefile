# Thin wrapper over the Go toolchain.

IMAGE   ?= progfarkas/acme-middleware
VERSION ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)$(shell test -z "$$(git status --porcelain . 2>/dev/null)" || echo -dirty)
GO      ?= go
SQLC    ?= docker run --rm -u $$(id -u):$$(id -g) -v $(CURDIR):/src -w /src sqlc/sqlc:1.30.0

.PHONY: all generate build test integration-test vet image

all: vet test build

# Regenerates internal/dbq from db/migrations + db/queries.sql (the output is committed).
generate:
	$(SQLC) generate

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X github.com/fzoli/acme-middleware/internal/app.Version=$(VERSION)" \
		-o bin/acme-middleware ./cmd/acme-middleware

vet:
	$(GO) vet ./...
	$(GO) vet -tags integration ./...

test:
	$(GO) test ./...

# Needs Docker: Postgres, Pebble, challtestsrv and the client images (lego, certbot, Traefik).
integration-test:
	$(GO) test -tags integration -count=1 -timeout 20m ./integration/...

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .
