# Artio Keyring — per-subject data encryption keys, and their destruction.

PG      ?= artio-keyring-test-pg
PGPORT  ?= 5455
TEST_DSN = postgres://postgres:dev@localhost:$(PGPORT)/artio_keyring?sslmode=disable

.PHONY: all fmt vet test test-db test-db-down clean

all: fmt vet test

fmt:
	@gofmt -l -w core keyvault custodian

vet:
	@cd core && go vet ./...
	@cd client && go vet ./...
	@cd keyvault && go vet ./...
	@cd custodian && go vet ./...

# The store's invariants are schema constraints and triggers. A mock would test
# the mock, so the store's tests need a real database and skip without one.
test:
	@cd core && go test ./... -count=1
	@cd client && go test ./... -count=1
	@cd custodian && go build ./...
	@cd keyvault && ARTIO_KEYRING_TEST_DSN="$(TEST_DSN)" go test ./... -count=1

test-db:
	@docker rm -f $(PG) >/dev/null 2>&1 || true
	docker run -d --name $(PG) \
		-e POSTGRES_PASSWORD=dev -e POSTGRES_DB=artio_keyring \
		-p $(PGPORT):5432 postgres:17-alpine >/dev/null
	@printf "waiting for postgres"; \
	for i in $$(seq 1 60); do \
		if docker exec $(PG) pg_isready -U postgres -q 2>/dev/null; then \
			echo " ready on localhost:$(PGPORT)"; exit 0; fi; \
		printf "."; sleep 1; \
	done; echo " timed out"; exit 1

test-db-down:
	@docker rm -f $(PG) >/dev/null 2>&1 || true

# A primary with a synchronous standby — the only configuration in which
# Artio Keyring will mint. Use this to see the replication gate refuse.
dr-up:
	@deploy/testenv/up.sh

dr-down:
	@deploy/testenv/down.sh

clean: test-db-down dr-down
