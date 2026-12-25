# Artio Keyring threat model

What Artio Keyring protects, who can decrypt what, and what the design accepts
rather than prevents. It describes the code as it is; where a control is a
deployment's responsibility, it says so.

## What is protected

| Asset | Where it lives | Protected by |
|---|---|---|
| Per-subject DEKs (AES-256) | Only ever plaintext inside an `artio-keyringd` request, zeroed after use | Wrapping under the operational KEK |
| Wrapped DEKs | `subject` rows, the database's WAL and backups, standbys, the mapped index file (`-index`, mode 0600), the process's in-memory delta | The operational KEK; erasure nulls the row and zeroes the index record |
| Retained copies (retention holds) | `retained_copy` rows wrapped under the restricted KEK | The restricted KEK and the `/v1/investigate` capability |
| Operational and restricted KEKs | `artio-keyringd` process memory (`mlockall`, no core dumps, not dumpable) on the primary; a read-only vault holds the operational KEK only; the file or variable they were read from | `ARTIO_KEYRING_KEK_FILE`/`_RESTRICTED_FILE` owner-only files, or with `-kek-set` a key set, which holds only ciphertext (the variables are refused unless `-allow-env-secrets` opts in, and warned about when it does) |
| API token, restricted capability | Callers' configuration; daemon memory | `_FILE` variants, constant-time comparison, TLS 1.3, optional mutual TLS |
| Plaintext values | Request bodies of `/v1/encrypt` and `/v1/decrypt` | TLS 1.3; never logged |

## Who can decrypt

Decryption needs a DEK, and a DEK needs a wrapped key **and** the KEK that wrapped it.

- **Anyone holding the operational KEK and any copy of the wrapped keys** can
  decrypt every live subject's data, offline, without the service. The copies
  are the table, its WAL and backups, every standby, and the mapped index
  file. That is why the KEK and those copies must have different custodians,
  and why the index file is to be handled like a backup. With `-kek-set`
  the KEK file is not the KEK: see [KEKs in a KMS](#keks-in-a-kms).
- **A caller with the API token and the restricted capability** can call
  `/v1/decrypt` and read any live subject's values back. The capability also
  opens identity reads, links, erasure, rotation and holds.
- **A caller with the token and the capability** can call `/v1/investigate`,
  which unwraps a retained copy under the restricted KEK and returns the DEK.
  Every call is recorded in the database in the same transaction and logged at
  warning level.
- **A workload with a reveal grant** can call `/v1/reveal/decrypt` and read
  back the values its grant covers: the columns and classes it names, for
  the purposes it names, up to its ceilings (kept in the database, so shared
  by replicas and kept across restarts) and `bulk_above` in the clear per
  grant per window and per run, until it expires; bulk leaves only sealed to
  a recipient key the grant names. Failed reveals are refunded and bounded by
  `max_failed_rows`, and an erasure waits for any reveal in flight on its
  subject. It presents a
  short-lived identity token, not the API token or the capability, so a
  leaked engine configuration holds no standing vault secret; a leaked token
  opens only that principal's grants, and only until it expires. Each
  request is audited with who, why, which column and how many. The column
  is declared by the caller: the vault cannot tell which column a ciphertext
  came from, so a grant's column list bounds what may be claimed and the
  audit records the claim.
- **A caller with only the API token** cannot decrypt, but see the oracle below.
- **Host root on a vault node** can read the KEKs that process holds out of
  its memory: both on the primary, the operational KEK alone on a read-only
  vault. The memory protections stop dumps and swap, not a privileged
  debugger. This is accepted: the vault host is the trust boundary.

An erased subject's DEK no longer exists under the operational KEK. Ciphertext
already in the lake stays unreadable for good, unless a retention hold kept a
restricted copy. The attestation says when that happened.

## The read-only (cloud) vault holds full decryption capability

A read-only vault serves a standby so that a cloud region can decrypt without
being able to issue keys. **It can still decrypt everything.** It is
started with the operational KEK, and the standby it reads replicates every
wrapped DEK, so a compromise of a read-only vault, or of its host, yields every
live subject's key. What it lacks is the power to change the estate: it cannot
mint, erase, link, or purge.

- **Treat it as a key-holding host**, with the same hardening, segmentation and
  custodianship as the primary. "Read-only" describes what it can change, not
  what it can read.
- **It does not hold the restricted KEK.** `artio-keyringd` asks the database
  whether it is a standby before it reads any restricted key material, and a
  read-only vault never reads `ARTIO_KEYRING_KEK_RESTRICTED`,
  `ARTIO_KEYRING_KEK_RESTRICTED_PRIOR` or their `_FILE` forms. If any of them
  is set, it refuses to start and names the variable, rather than ignoring
  it: a configuration that hands the restricted KEK to the decrypting region
  is a mistake to fix. Retention holds and `/v1/investigate`, the only users
  of that key, are refused on a read-only vault with a 403 that names the
  primary. A compromise of a read-only vault therefore yields live subjects'
  keys, but not the copies retained past an erasure. A vault started
  read-only stays read-only even if its database is later promoted; a restart
  loads the restricted KEK and serves as a primary.
- **Erasure reaches it late.** `LISTEN`/`NOTIFY` does not cross streaming
  replication, so a read-only vault learns of erasures by its sweep, which runs
  hourly. For up to an hour after an erasure (and always within the 24-hour
  attested bound), a read-only vault may still serve that subject's key.
- **Prefer an interactive decryption API** from the primary site where the
  latency allows. The README's "Decrypting in the cloud" section discusses
  this trade. Replicating key material into a region is a choice to make
  explicitly.

## The deterministic-encryption oracle

With `determinism: "subject"`, a value's ciphertext depends only on the
subject's key and the value. That is what makes the column joinable. It also
means `/v1/encrypt` answers the question "would this subject's value X encrypt
to the ciphertext I can see in the lake?" for any X the caller names. For a
low-entropy column such as a date of birth, a postcode or a diagnosis code, a
caller who can reach the endpoint and read the lake can recover the column by
guessing, without ever calling `/v1/decrypt`. This is inherent to deterministic
encryption, and no choice of cipher removes it. The only remedy is to control
who may ask, how fast, and on the record.

The controls:

| Control | How |
|---|---|
| Authentication on every data endpoint, encrypt included | `ARTIO_KEYRING_API_TOKEN` (or `_FILE`); unset refuses everything |
| Estate membership | `-client-ca` requires a client certificate on every connection |
| Switch it off | `-disable-deterministic-encryption` refuses `determinism: "subject"` with 403. Use it where no column needs to join on ciphertext |
| Per-caller rate limit | `-deterministic-rate` (values/s) and `-deterministic-burst`, per client-certificate subject, or per remote address without mutual TLS. Over the rate is a retryable 429; a single request above the burst is a 413 |
| Audit | Every encrypt logs `determinism` and `caller`, refusals log at warning, and `artio_keyring_deterministic_values_total` and `artio_keyring_refusals_total{reason="deterministic_rate"\|"deterministic_disabled"}` count them |

**Residual risk.** One API token is shared by every pipeline, so a pipeline
that may encrypt deterministically can query the oracle at its permitted rate.
A rate limit sized for bulk loads is a speed bump, not a barrier. What closes
the oracle is keeping the token and the endpoint away from anyone who can also
read the lake, or turning the mode off. Prefer `determinism: "none"` for any
column that is not a join key, and pseudonymise columns that must group across
people (ADR 0001 §3).

## Secrets in the environment

Each KEK, the prior KEKs, the API token, the restricted capability and the DSN
can be given as `NAME_FILE`. The file must be a regular file that group and
other cannot access. Docker and Kubernetes secrets (mounted 0400) and systemd
`LoadCredential=` produce exactly that, and anything looser is refused at
startup. The variable form is refused by default. Under the opt-in,
`-allow-env-secrets` or `ARTIO_ALLOW_ENV_SECRETS=1`, it is accepted, removed
from the process environment once read, so children do not inherit it, and the
daemon logs one warning per variable, naming the variable (never the value) and
recommending `NAME_FILE`. The kernel's copy in `/proc/<pid>/environ` cannot be
removed, which is why the file form is the recommendation. Decoded KEK bytes
are cleared once the cipher is built.

That residual exposure is closed by default (through v1.2.0 it was opt-in, as
strict mode): a secret supplied only as the plain variable is a startup error
naming the variable, asking for `NAME_FILE` and naming the opt-in, and both
forms set is an error as well, so no secret this repository reads reaches the
process environment unless the operator opted in. `-require-secret-files` and
`ARTIO_REQUIRE_SECRET_FILES=1` still parse, restate the default, and win over
the opt-in. Two things remain outside it: a variable a library reads for
itself, such as `PGPASSWORD` read by the Postgres driver, never passes through
the check; and nothing here protects the files themselves from root or the
service user on the host, which the host's controls own.

## KEKs in a KMS

By default a KEK is hex in an owner-only file, and that file with a copy of
the table decrypts everything offline. With `-kek-set` the vault's key
set holds the KEK sealed under a data key that only the KMS can
open, and the daemon has the KMS open it once, at start
([ADR 0003](adr/0003-keks-are-wrapped-by-a-kms.md)).

| Someone who has | File custody | KMS custody |
|---|---|---|
| The KEK file and a copy of the table, its backups or the index file | Decrypts everything, offline, with no record | Decrypts nothing |
| Those, and an identity the KMS lets decrypt | The same | Opens the KEK, by a call the KMS logs and can refuse. From then on it is offline |
| Write access to the KEK file | Can have new subjects wrapped under a KEK they know | Needs to create data keys with the KMS key as well, and a KEK that opens the rows its version already has |
| Root on a running vault host | Reads the KEK from memory | The same |

What remains:

- **What a wrapped KEK is for is held by our own seal** (AES-256-GCM, with the
  vault id, kind and version as its associated data), whichever KMS opens the
  data key. That the KMS checks them too is a second lock.
- **The KEK is in the daemon's memory** for as long as it runs, locked and kept
  out of dumps as before. The KMS does not protect a running host.
- **The daemon's KMS credential is on the same host as the wrapped KEK.**
  Someone with both, and a network path to the KMS, is the second row. Prefer
  an identity the platform issues (an instance or task role, Kubernetes auth)
  or an AppRole secret id bound to the host's address, over a long-lived token.
- **`SIGHUP` moves the daemon to another database**, the one its DSN file names,
  and only to one with this vault's id. Whoever can write that file and signal
  the daemon could already restart it on it.
- **Revoking the KMS key does not reach a running daemon.** Disable the key and
  stop the daemons. A KEK already taken from memory needs a KEK rotation, and
  even that does not protect copies of the table made before it.
- **A new KEK version has no rows to be checked against.** Someone who may
  create data keys with the KMS key and replace the wrapped file before a rotation can
  choose the next KEK. Give that permission to the custodians alone, and not to
  the daemon.
- **A hex KEK file that existed still decrypts** what it decrypted, wherever a
  copy of it is. After moving to a KMS, destroy every copy or rotate the KEK.
- **A Transit key that can leave Vault protects nothing.** With `exportable` or
  `allow_plaintext_backup`, whoever may read or back up the key can open the
  wrapped KEKs offline. `key-set` warns when it can see either; the daemon does
  not look.
- **Ranger KMS keeps its master key in its own database** unless it is given an
  HSM, under a password and a weak cipher
  ([ADR 0003](adr/0003-keks-are-wrapped-by-a-kms.md#ranger-kms)). A copy of that
  database is close to a copy of its keys: keep it, and its backups, away from
  whoever can copy ours.
- **With an RSA key in Azure, reading the key is enough to wrap.** Its public
  half makes data keys that the vault opens, with no call to log. Give the right
  to read it to the custodians alone, or use an AES key in a Managed HSM
  ([docs/cloud-kms.md](cloud-kms.md#azure-key-vault-and-managed-hsm)).
- **A KEK the daemon could not check is logged, not refused.** Its sample of rows
  is bounded in time, and a version it could not sample is a `kek check: NOT
  CHECKED` warning.
- **Two KMS keys keep the two KEKs apart.** One key for both is refused, because a
  read-only vault's identity could then open the restricted KEK if it obtained the
  wrapped form.
- **Who may move the vault is in its keys.** Each wrapped KEK names the approver of its
  KMS, and of the one before while that is kept. Through Artio nobody moves the vault to
  another KMS, or retires the previous one, without that approver's signature, whoever
  has the vault host and the operator's directory
  ([ADR 0004](adr/0004-a-vault-moves-between-kmss-with-approval.md)). It is a rule of our
  programs: someone who can open the KEKs can do anything with them in code of their own.
- **A previous KMS that is kept is a second way in**, as well as the way back. Its
  approver can go back and move the vault elsewhere. Retire it when it is no longer
  wanted, and before it is decommissioned: while it is neither there nor retired, no KEK
  can be rotated.
- **Vault Transit without an HSM** holds its key in Vault's memory and, sealed,
  in Vault's storage. It moves the key off the vault host and puts a log and a
  policy in front of it; it is not hardware custody.

Every use of a KMS key is a log line, `"msg":"key custody"`, with `op`,
`kms_key`, `vault_id`, `kind`, `version`, `outcome` and `kms_request_id`, which
finds the same call in Vault's audit log, CloudTrail or Azure Key Vault's
diagnostic log (Ranger KMS and Google Cloud KMS name no
request: look for the principal, the key and the time). It is a log line and
not a row because a read-only vault cannot write one, and because the KMS's own
log is the record its operators hold.

## Writes a failover must not lose

These writes commit only when a synchronous standby has them, as a mint does.
Without one they are refused with a retryable 503 and change nothing:

| Write | What losing it to a failover would do |
|---|---|
| Erasure, purge of a retained copy | bring back a key that was attested destroyed |
| KEK rotation batch | leave rows only the old KEK opens, after coverage said it could be retired |
| Identity link | make a later erasure miss a key and still attest to the whole person |
| Retention hold | let the key be destroyed inside the obligation |
| Investigation record | leave a key read with no record of who read it |

The check runs in the write's own transaction, after its row locks, and reads
`synchronous_commit` as that session has it, so a value lowered by the DSN or
the role is refused. An investigation is refused before the key is opened, and
returns it only after the record has committed.

A load naming a retention class attaches or extends a hold every time, so it
stops without a standby even when every subject is known. A load without one
still encrypts and decrypts known subjects.

What remains:

- Under `-skip-replication-gate` these writes are durable on the primary only.
  An attestation and an investigation's response say so
  (`replication.confirmed_on_standby: false`), and also when the replication
  status could not be read.
- The check precedes the commit. If the last synchronous standby goes in
  between, the commit waits for it to return. A caller that gives up during
  that wait gets an error and no attestation, but the primary has committed.
  Erase again: the call is refused until a standby is in sync, and then its
  attestation is confirmed (`keys_destroyed` is empty the second time; the
  first call's `erasure_event` row lists them). Do not end the wait with
  `pg_cancel_backend`: PostgreSQL then reports success for a commit no standby
  has.
- A standby that connects counts once it has replayed a message that the vault writes to
  the log after that, and never while it is ahead. PostgreSQL itself compares positions
  only: a primary brought back from an older image gets its commits confirmed by a
  standby that will not apply them. While a synchronous standby has not shown this, the
  gated writes are refused: where several are configured, it may be the one that confirms.
- An asynchronous standby can lag the erasure. Promoting one while a
  synchronous standby exists can bring a destroyed key back.
- Dataset sightings are not gated: a known subject must stay encryptable
  without a standby. A failover can lose one, and a later attestation then
  omits that dataset. The key is destroyed all the same.
- Reveal counts are not gated. A failover can lose recent ones, and a grant can
  then reveal that many values again within its window.

## Erasing a whole person

An erasure is of every identifier linked to a person, so an identifier that
fell out of its group would keep its key while the attestation named the rest.
Links and erasures lock the whole group before they read it, and a load never
writes who an identifier belongs to. Releases up to v1.6.4 could break a group:
`deploy/identity/check.sql` finds any that are, and `deploy/identity/repair.sql`
repairs them.

## Overload

Each request holds exactly one database connection from `BEGIN` to `COMMIT`,
and the replication gate runs on that same transaction. Before this, the gate
took a second connection, and 896 callers against a pool of 600 deadlocked the
vault. `TestMintManyCallersSmallPool` and
`TestManyMintingCallersSmallPoolThroughTheAPI` run 64 callers against 4
connections. On top of that, `-max-inflight` defaults to the pool size less
two, so a burst queues in the service for `-queue-wait` and is then refused
with a retryable 503 (`artio_keyring_refusals_total{reason="overloaded"}`)
rather than waiting without bound for a connection.

## Out of scope

- The security of PostgreSQL, its replication, and its backups, beyond the
  invariants the schema enforces.
- Destruction of wrapped keys in backups and WAL. They age out on the estate's
  backup-retention schedule, which is the estate's to set. Until then a copy and
  the KEK together open what it holds, also for a person erased since.
- The security of the KMS that a key set names, and what stands behind it.
