# The key vault, as a scratch image.
#
# The same shape Artio Custody uses for the services that hold key material, and for
# the same reason: a statically linked binary, a CA bundle, and nothing else.
# There is no shell to pivot into and no package manager to install one with.
#
#   docker build -f deploy/Dockerfile -t xogtatech/artio-keyringd .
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
COPY kms/go.mod kms/go.sum* kms/
RUN go mod download all 2>/dev/null || true

COPY . .

# CGO off is what allows a scratch image at all. The flags strip the symbol
# table and the build path: a stack trace from a process that has held a DEK
# should not carry the developer's directory layout. Nor is it a program that was built
# with the tag leaveout, which is for tests alone and leaves checks of clean out.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/artio-keyringd ./keyvault/cmd/artio-keyringd && \
    go version -m /out/artio-keyringd >/tmp/built && ! grep leaveout /tmp/built

# A CA bundle for Postgres TLS. Copied from the builder rather than installed at
# runtime, because the runtime has no package manager.
FROM alpine:3 AS certs
# Only the CA bundle leaves this stage; the current ca-certificates of the
# Alpine release is what is wanted, and Alpine drops superseded versions, so a
# pin would break the build at the next CA update.
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates

FROM scratch
# The runtime is scratch: there is no shell or probe binary for a HEALTHCHECK
# to run. Kubernetes probes the service's /live and /ready endpoints instead.
# checkov:skip=CKV_DOCKER_2: scratch image with no probe binary; liveness and readiness are Kubernetes probes
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/artio-keyringd /artio-keyringd

# Non-root, numeric because there is no /etc/passwd in scratch.
USER 65532:65532

ENTRYPOINT ["/artio-keyringd"]

# ---------------------------------------------------------------------------
# Sizing, once the index is mapped.
#
# A full six-arm load — three sources, cold then warm, twelve million subjects
# and 934,864 tokens — ran to completion in a 4 GB container with all three
# protections applied, peaking at 2.14 GiB and never restarting.
#
# The same workload killed the previous vault twice: at 4 GB partway through the
# first source, and at 10 GB on the second. The difference is not tuning. That
# version held every subject in a Go map, which mlockall cannot page out; this
# one holds them in a mapped file the kernel owns, and only the delta — subjects
# minted since the index was last built — is in the heap.
#
#   10,040,001 subjects, index built     554 MB on disk, 9.9s
#   resident with it mapped               79 MB in a 1 GB container
#   resident mid-load, delta unbuilt    2.14 GB in a 4 GB container
#
# Build the index periodically. It is what drains the delta back to the file,
# and a vault that never builds one keeps every subject in the heap — correct,
# but back to sizing for the estate:
#
#   artio-keyringd -index /idx/resolve.idx -build-index
#
# The build needs CAP_IPC_LOCK too, because hygiene is applied before anything
# else runs. A vault pointed at an index it has not written yet starts anyway
# and keeps everything in the delta.
