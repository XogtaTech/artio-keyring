# The key vault, as a scratch image.
#
# The same shape Custody uses for the services that hold key material, and for
# the same reason: a statically linked binary, a CA bundle, and nothing else.
# There is no shell to pivot into and no package manager to install one with.
#
#   docker build -f deploy/Dockerfile -t keyring/keyvaultd .
#
# It matters more here than it looks. Under the data-in endpoints this process
# holds plaintext values for the length of a request as well as unwrapped keys,
# and the memory protections it applies at startup — mlockall, RLIMIT_CORE=0,
# PR_SET_DUMPABLE=0 — exist only on Linux. Run on a development Mac the binary
# reports honestly that it applied none of them; run here they take effect.
#
# The container needs CAP_IPC_LOCK and an unlimited memlock ulimit, or mlockall
# fails and the process refuses to start rather than running unprotected:
#
#   docker run --cap-add=IPC_LOCK --ulimit memlock=-1:-1 ...

ARG GO_VERSION=1.26

FROM golang:${GO_VERSION}-alpine AS build
ARG TARGETARCH

WORKDIR /src

# Module files first, so a source-only change does not re-resolve modules.
COPY go.work ./
COPY core/go.mod core/go.sum* core/
COPY client/go.mod client/go.sum* client/
COPY custodian/go.mod custodian/go.sum* custodian/
COPY keyvault/go.mod keyvault/go.sum* keyvault/
RUN go mod download all 2>/dev/null || true

COPY . .

# CGO off is what allows a scratch image at all. The flags strip the symbol
# table and the build path: a stack trace from a process that has held a DEK
# should not carry the developer's directory layout.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/keyvaultd ./keyvault/cmd/keyvaultd

# A CA bundle for Postgres TLS. Copied from the builder rather than installed at
# runtime, because the runtime has no package manager.
FROM alpine:3 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/keyvaultd /keyvaultd

# Non-root, numeric because there is no /etc/passwd in scratch.
USER 65532:65532

ENTRYPOINT ["/keyvaultd"]

# ---------------------------------------------------------------------------
# Sizing, which mlockall turns from a soft constraint into a hard one.
#
# Locked memory cannot be paged, so the container must hold the whole resident
# index plus peak heap or the kernel kills it. Measured on a 10M-subject cold
# mint, sampled once a minute:
#
#   t+1m 1.12  t+2m 2.13  t+3m 2.49  t+4m 3.97  t+5m 4.43  t+6m 4.45  t+7m 4.57 GiB
#
# The index itself settles near 0.82 GB for 12M subjects, so **sizing for the
# index is wrong by a factor of five**: it is Go's growing heap during minting
# that dominates, and MCL_FUTURE pins that too. A 4 GB limit was killed partway
# through one source; 10 GB was killed on the second, because a multi-source run
# accumulates subjects across arms without releasing.
#
# Budget for peak, not steady state, and give a 12M-subject estate more than
# 10 GB if it mints several sources in one run.
