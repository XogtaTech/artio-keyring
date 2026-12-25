# Artio Keyring — per-subject data encryption keys, and their destruction.

PG      ?= artio-keyring-test-pg
PGPORT  ?= 5455
TEST_DSN = postgres://postgres:dev@localhost:$(PGPORT)/artio_keyring?sslmode=disable

.PHONY: all fmt vet test test-db test-db-down dr-up dr-down test-dr test-linked test-kms test-ranger test-kms-switch clean

all: fmt vet test

fmt:
	@gofmt -l -w core kms keyvault custodian

vet:
	@cd core && go vet ./...
	@cd client && go vet ./...
	@cd kms && go vet ./...
	@cd keyvault && go vet ./...
	@cd custodian && go vet ./...

# The store's invariants are schema constraints and triggers. A mock would test
# the mock, so the store's tests need a real database and skip without one.
test:
	@cd core && go test ./... -count=1
	@cd client && go test ./... -count=1
	@cd kms && go test ./... -count=1
	@cd custodian && go build ./...
	@cd keyvault && ARTIO_KEYRING_TEST_DSN="$(TEST_DSN)" go test ./... -count=1

test-db:
	@docker rm -fv $(PG) >/dev/null 2>&1 || true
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
	@docker rm -fv $(PG) >/dev/null 2>&1 || true

# A primary with a synchronous standby — the only configuration in which
# Artio Keyring will mint. Use this to see the replication gate refuse.
dr-up:
	@deploy/testenv/up.sh

dr-down:
	@deploy/testenv/down.sh

# The gated writes against that pair: with the standby in sync, asynchronous,
# stopped and back. It changes the primary's settings and restarts the standby.
test-dr:
	@cd keyvault && \
	ARTIO_KEYRING_DR_PRIMARY_DSN="postgres://postgres:dev@127.0.0.1:5456/artio_keyring?sslmode=disable" \
	ARTIO_KEYRING_DR_STANDBY_DSN="postgres://postgres:dev@127.0.0.1:5457/artio_keyring?sslmode=disable" \
	ARTIO_KEYRING_DR_STANDBY_CONTAINER=artio-keyring-pg-standby \
	ARTIO_KEYRING_DR_PRIMARY_CONTAINER=artio-keyring-pg-primary \
		go test ./pgstore -run TestDR -v -count=1 -timeout 10m

# The primary's host brought back from an older image, in three states, each on a new pair.
test-older-image:
	@for state in ahead past equal; do \
		deploy/testenv/up.sh >/dev/null && (cd keyvault && \
		ARTIO_KEYRING_DR_PRIMARY_DSN="postgres://postgres:dev@127.0.0.1:$${PORT:-5456}/artio_keyring?sslmode=disable" \
		ARTIO_KEYRING_DR_STANDBY_DSN="postgres://postgres:dev@127.0.0.1:$${PORT_STANDBY:-5457}/artio_keyring?sslmode=disable" \
		ARTIO_KEYRING_DR_STANDBY_CONTAINER=$${STANDBY:-artio-keyring-pg-standby} \
		ARTIO_KEYRING_DR_PRIMARY_CONTAINER=$${PRIMARY:-artio-keyring-pg-primary} \
		go test ./pgstore -run "TestAPrimaryFromAnOlderImageMintsNothing/$$state" -v -count=1 -timeout 5m) || exit 1; \
	done

# A linked person written, read by every name and erased, through the daemon
# (primary and read-only standby) and the CLI, against that pair.
test-linked:
	@deploy/testenv/linked.sh

# KEKs kept in a KMS: a real Vault Transit and an AWS KMS emulator in
# containers, then the daemon with Vault against that pair, whose standby it
# promotes at the end.
test-kms:
	@deploy/testenv/kms.sh

# The same with a real Ranger KMS (kms/testenv/ranger.sh: 3 GB of memory, a
# 650 MB download). RANGER_DIR=<dir> uses one that `ranger.sh up <dir>` started.
test-ranger:
	@KMS=ranger-kms deploy/testenv/kms.sh

# A vault moved between two real KMSs: FROM and TO are vault or ranger-kms.
test-kms-switch:
	@FROM=$(or $(FROM),vault) TO=$(or $(TO),vault) deploy/testenv/kms-switch.sh

clean: test-db-down dr-down
