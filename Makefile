# Artio Keyring — per-subject data encryption keys, and their destruction.

PG      ?= artio-keyring-test-pg
PGPORT  ?= 5455
TEST_DSN = postgres://postgres:dev@localhost:$(PGPORT)/artio_keyring?sslmode=disable

.PHONY: all fmt vet test test-db test-db-down dr-up dr-down test-dr test-linked test-clean test-kms test-ranger test-kms-switch test-clouds test-cloud-switch live-kms clean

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

# What is left of erased keys goes from the files and the log of that pair, and the
# evidence is true. It promotes the standby at the end. CASES="late second" runs some alone.
test-clean:
	@deploy/testenv/clean.sh

# KEKs kept in a KMS: a real Vault Transit and an AWS KMS emulator in
# containers, then the daemon with Vault against that pair, whose standby it
# promotes at the end.
test-kms:
	@deploy/testenv/kms.sh

# The same with a real Ranger KMS (kms/testenv/ranger.sh: 3 GB of memory, a
# 650 MB download). RANGER_DIR=<dir> uses one that `ranger.sh up <dir>` started.
test-ranger:
	@KMS=ranger-kms deploy/testenv/kms.sh

# A vault moved between two real KMSs: FROM and TO are vault or ranger-kms,
# or a cloud's name for one simulated on this machine (kms/testenv).
test-kms-switch:
	@FROM=$(or $(FROM),vault) TO=$(or $(TO),vault) deploy/testenv/kms-switch.sh

# The daemon with each cloud's KMS, as kms/kmstest/cloudfake plays them on this
# machine: no cloud is asked. CLOUDS=<name> runs one of them.
CLOUDS ?= gcp-kms azure-keyvault aws-kms
test-clouds:
	@for c in $(CLOUDS); do $(MAKE) --no-print-directory dr-up && KMS=$$c deploy/testenv/kms.sh || exit 1; done

# A vault moved between KMSs, one of them or both a cloud's, simulated: from Vault to
# each cloud and back, and from one AWS account and region to another.
CLOUD_SWITCHES ?= vault:gcp-kms gcp-kms:vault vault:azure-keyvault azure-keyvault:vault \
	vault:aws-kms aws-kms:vault aws-kms:aws-kms-elsewhere
test-cloud-switch:
	@for s in $(CLOUD_SWITCHES); do $(MAKE) --no-print-directory dr-up && \
		FROM=$${s%:*} TO=$${s#*:} deploy/testenv/kms-switch.sh || exit 1; done

# One check of a real cloud KMS, with a key that exists. It creates and deletes
# nothing there. docs/cloud-kms.md has what each variable is:
#   make live-kms KMS=gcp-kms KEY=... WARN_KEY=... CUSTODIAN=<dir> VAULT=<dir>
live-kms:
	@test -n "$(KMS)" || { echo "KMS=gcp-kms, azure-keyvault or aws-kms is needed" >&2; exit 2; }
	@cd kms && KMS_LIVE="$(KMS)" KMS_LIVE_KEY="$(KEY)" KMS_LIVE_WARN_KEY="$(WARN_KEY)" \
		KMS_LIVE_CUSTODIAN="$(abspath $(CUSTODIAN))" KMS_LIVE_VAULT="$(abspath $(VAULT))" \
		go test ./open -run '^TestRealService$$' -v -count=1

clean: test-db-down dr-down
