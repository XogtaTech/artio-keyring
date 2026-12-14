# Security policy

## Reporting a vulnerability

Email **security@xogtatech.com**. Please include what you found, how to
reproduce it, and the commit you tested. Do not include real personal data.
Use made-up subjects and values.

We aim to acknowledge within 3 business days. We will tell you what we intend
to do and keep you informed until it is fixed. Please give us a reasonable
chance to ship a fix before you disclose publicly.

There is no bug bounty.

## Scope

In scope: the code in this repository, which is `artio-keyringd`
(`keyvault/`), the `artio-keyring` operator CLI (`custodian/`), the client
library (`client/`) and the shared packages (`core/`), plus the schema, the
deploy scripts and the container image built from them. Of particular
interest:

- reading a DEK, a KEK or a plaintext value without the credential the design
  requires (see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md));
- an erased subject being served a key, or issued a new one;
- bypassing the replication gate, the rotation approval or the schema
  invariants.

Out of scope:

- risks the threat model already accepts, such as host root on a vault node
  reading keys from memory, the read-only vault's ability to decrypt, or an
  authorised caller using deterministic encryption as an equality oracle
  within its permitted rate;
- deployments run with `-dev-*` flags or without TLS;
- a secret read from a plain environment variable on a deployment that opted
  in with `-allow-env-secrets` (or `ARTIO_ALLOW_ENV_SECRETS=1`): the default
  refuses that form; the opt-in is warned about at startup and documented as
  exposed (see the threat model, "Secrets in the environment");
- a variable a library reads for itself, such as `PGPASSWORD`, which this
  repository's secret handling cannot see;
- PostgreSQL, Go, and other third-party software themselves. Report those
  upstream.

## Audits

All security review of this repository so far has been internal. No
independent third-party audit has been carried out.

General enquiries: contact@xogtatech.com.
