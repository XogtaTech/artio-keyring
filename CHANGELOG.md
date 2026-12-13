# Changelog

Earlier releases are described on the GitHub releases page.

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
