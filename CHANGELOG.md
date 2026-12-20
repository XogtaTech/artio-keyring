# Changelog

Earlier releases are described on the GitHub releases page.

## Unreleased

### Fixed
- An index build no longer corrupts the dataset table when a dataset name is
  longer than 65,535 bytes. Each name is stored after a 16-bit length, which
  wrapped, so a reader parsed the rest of the name as further datasets.
  `shardidx.Writer.SetDatasets` now refuses such a name, and the index build
  leaves that dataset out of the sighting bitmap, as it does a 65th dataset:
  its sightings are answered from the delta and the database instead.
- Each static-analysis suppression now states what bounds the value or why
  the input is trusted on that specific line, replacing reasons shared across
  unrelated lines.
- An index file whose header claims more entries, or a keyed section larger,
  than the file holds is refused at open with an error. The bounds were
  computed by multiplying the counts read from the file, so a crafted count
  could wrap the sum past the truncation check and panic the reader building
  its sparse index (version 1 files, which carry no header checksum) or
  slicing the keyed section (a wrapped keyed-section offset). They are now
  checked by division against the file size. A fuzz target (`FuzzOpen`)
  covers `shardidx.Open`.
- Static-analysis findings that are not defects (gosec, Semgrep, Checkov,
  hadolint, ShellCheck) carry an inline suppression stating why, one per
  finding; `deploy/Dockerfile` records why the scratch image has no
  `HEALTHCHECK`.

## v1.4.0

### Added
- `-version` on `artio-keyringd` and `artio-keyring`, printing the version
  stamped into `main.version` at link time: in a platform drop, the full
  version such as `1.3.1.1.0.0.0-1`. An unstamped build says `dev`.
- Authorised reads: `POST /v1/reveal/decrypt`, routed when
  `artio-keyringd -reveal-policy` names a reveal policy. An engine presents a
  workload identity token (RS256, verified against the issuer's JWKS;
  audience `-reveal-audience`, default `artio-keyring`) instead of the API
  token and the restricted capability, and names a purpose, column and class;
  the values open only when a grant covers all of them within its
  per-request ceiling, its volume per window, its rate and its lifetime, and
  a bulk grant needs two approvers other than its principal. It resolves and
  never mints; an erased subject is 410 and an unknown one 404, with no
  values. Every request, allowed or refused, writes one `"msg":"reveal"`
  audit line with principal, purpose, column, class, grant, run and query ids
  and counts, never a subject or a value. The policy format is shared with
  Artio Custody's gateway (`keyvault/reveal`); the design is artio-ingest
  ADR 0004.
- `POST /v1/reveal/check`, routed beside `/v1/reveal/decrypt` when a reveal
  policy is loaded: under the same workload identity token,
  `{"purpose","column","class"}` is answered with the matching grant's id,
  principal, `not_after`, `max_rows`, `max_rows_per_request`, `remaining`
  (volume left in the current window) and `approvers` (distinct, not the
  principal). It matches as a reveal does and opens and charges nothing; a
  refusal is the same 401/403/400 with `reason` and the closest `grant`.
- Reveal audit lines carry `op` (`decrypt` or `check`). The shared policy
  format gains Custody's optional `bulk_above`, which Keyring accepts and
  does not apply.

## v1.3.1

### Fixed
- `deploy/testenv/up.sh` waited for Postgres over its local socket, which
  the official image's start-up server also answers; the next command could
  find no server. It now waits over TCP.

## v1.3.0

### Upgrade notes
- **Breaking default: secrets come from files.** `artio-keyringd` and the
  `artio-keyring` CLI now refuse a secret supplied as a plain environment
  variable (`ARTIO_KEYRING_KEK`, `ARTIO_KEYRING_KEK_RESTRICTED`, both `_PRIOR`
  forms, `ARTIO_KEYRING_API_TOKEN`, `ARTIO_KEYRING_RESTRICTED_CAPABILITY`,
  `ARTIO_KEYRING_DSN`). Move each to `NAME_FILE`, naming an owner-only file
  (mode 0400 or 0600). The startup error names the variable to move.
  One-line opt-out: `-allow-env-secrets` or `ARTIO_ALLOW_ENV_SECRETS=1`
  (each variable is then accepted and warned about once, as before).
- `-require-secret-files` and `ARTIO_REQUIRE_SECRET_FILES` keep working and
  now restate the default; set together with the opt-in, they win.
- Not covered: variables a library reads for itself, such as `PGPASSWORD`
  for the Postgres driver. Put the password in the DSN file instead.

### Added
- core/secretenv: `Strict`, `AllowEnvEnv` (`ARTIO_ALLOW_ENV_SECRETS`) and
  `AllowEnvFlag` (`allow-env-secrets`). An unrecognisable value of
  `ARTIO_ALLOW_ENV_SECRETS` is an error, as for `ARTIO_REQUIRE_SECRET_FILES`.

### Changed
- The refusal names the variable, its `NAME_FILE` form and the opt-in; the
  opted-in warning names the opt-in that let the variable through.
- deploy/testenv and the docs use `NAME_FILE` throughout and no longer pass
  `-require-secret-files`.
- Dependencies pinned to tagged versions: keyvault and custodian require
  core v1.3.0 (module tag `core/v1.3.0`) instead of a pseudo-version.

## v1.2.0

### Added
- Strict secret mode: `-require-secret-files` on `artio-keyringd` and on the
  `artio-keyring` CLI, or `ARTIO_REQUIRE_SECRET_FILES=1` in the environment.
  A secret supplied only as the plain variable `NAME` is then a startup error
  naming the variable and asking for `NAME_FILE`; the variable is still removed
  from the environment. Every KEK, credential and the DSN of `artio-keyringd`
  is covered, as are both credentials of the CLI. An unrecognisable value of
  `ARTIO_REQUIRE_SECRET_FILES` is an error rather than "off". Default stays
  lenient.
- core/secretenv: `LoadStrict`, `RequireFiles`, `EnvWarning`, `Warnings`,
  `ErrEnvRefused` and the `RequireFilesEnv` / `RequireFilesFlag` names, so other
  binaries (Artio Custody) honour the same switch.
- CI: govulncheck over every module; a reachable vulnerability with a fixed
  release fails the run.

### Changed
- A secret read from the plain variable rather than `NAME_FILE` is warned about
  once per variable per process, naming the variable and never the value. The
  `artio-keyring` CLI now warns too; `artio-keyringd` already warned, and now
  uses the same shared wording.
- `artio-keyring` takes `-require-secret-files` before the command
  (`artio-keyring -require-secret-files status ...`).
- keyvault and go.work: Go floor `go 1.26.0` with `toolchain go1.26.12`
  (was `go 1.26.11`).
- Dependencies pinned to tagged versions: artio-obs v1.1.1, and keyvault and
  custodian require core v1.2.0.

### Upgrade notes
- Nothing changes unless strict mode is turned on. Before turning it on, move
  every secret given as `NAME` to an owner-only file named by `NAME_FILE`.
