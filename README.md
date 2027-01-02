# Artio Keyring

Per-subject data encryption keys, and their destruction.

Artio Keyring gives every person their own key. Encrypt a column under it and you can
later destroy that one key and stop being able to read that one person's data —
across every dataset it reached, without rewriting a single file. That is
crypto-shredding, and it is the difference between an erasure you can evidence
and an erasure you have to argue for.

```
$ artio-keyring erase -subject MC:70400 -reason "GDPR Art.17 DSR-2026-8812"
MC:70400: erased
  covering MC:70400, mainframe:400, patient:1234
  across claim_10m, hard_txn
  2 key(s) destroyed: dek-ndQL9up90nJF, dek-kFxcB6i1EG4G
  evidence: erasure-evidence/erase-MC_70400-20260830T224651.992Z.json
```

One request. Two source systems that had never heard of each other's customer
numbers. No file rewritten.

**Pilots, commercial licences and questions:** contact@xogtatech.com. Part of
the [Artio data platform](https://github.com/xogtatech/artio).

## Status

| Area | State |
|---|---|
| Per-subject keys, minting, `enc:` envelope | Implemented and tested |
| Erasure with attestation, identity linking, retention holds and investigations | Implemented; invariants enforced by the schema |
| Replication gate (mint, erase, purge, rotate, link, hold and investigate only with a synchronous standby) | Implemented; time-boxed skip with a one-way ratchet |
| Resolve index (in-memory or mapped file) | Implemented |
| Read-only vault on a standby | Implemented; see the threat model for what it can read |
| KEK rotation | Implemented: online, resumable, approved by a merged pull request |
| Authorised reads for engines (`POST /v1/reveal/decrypt`, `POST /v1/reveal/check`, `POST /v1/reveal/export`) | Implemented: a workload identity token and a grant (purpose, column, class, ceilings, optional rate, expiry) instead of the shared token and capability; a grant reveals at most `bulk_above` values in the clear per (sliding) window and one run at most `bulk_above` in all (default 10,000), beyond which values leave only as an HPKE-sealed export to a recipient key the grant names; failed reveals are refunded and bounded by `max_failed_rows`; ceilings, rate and run counts are kept in the vault's Postgres, shared by replicas and kept across restarts; an erasure waits for reveals in flight on its subject; a check answers whether a grant covers a request without charging it; every request audited without values |
| KMS custody of the KEKs (`-kek-set`) | Implemented for HashiCorp Vault Transit (tested against Vault 2.2.2) and Ranger KMS (tested against 2.9.0) and, tested against simulated servers and not yet against the real services, for AWS KMS, Google Cloud KMS and Azure Key Vault with Managed HSM ([docs/cloud-kms.md](docs/cloud-kms.md)): the vault's key set holds ciphertext the KMS opens at start. A vault moves from one to another with the approval of the one it leaves. The default is hex KEKs in owner-only files |

The current release is v1.6.6 ([CHANGELOG.md](CHANGELOG.md)). [ADR 0001](docs/adr/0001-artio-keyring-is-a-separate-product-from-artio-custody.md)
records why this is a separate product from Artio Custody, and
[docs/history/design-notes.md](docs/history/design-notes.md) holds the
design reasoning and measurements that used to live here.

## What it does not do

- **A KMS holds the KEKs at rest, not in use.** With `-kek-set` the
  daemon asks the KMS to open each KEK at start and then keeps it in locked
  memory, so root on a vault host can still read it there. Without
  `-kek-set`, KEKs are hex in owner-only files, and whoever holds the
  operational KEK and a copy of the table can decrypt offline: keep their
  custodians separate.
- **No PKCS#11.** It needs cgo, and the daemon is one static Go binary. An
  on-premises HSM is reached through a KMS that uses it
  ([ADR 0003](docs/adr/0003-keks-are-wrapped-by-a-kms.md#reaching-an-hsm)).
- **The read-only (cloud) vault can decrypt everything it serves.** It holds
  the operational KEK, and its standby holds every wrapped key. It cannot
  mint, erase, link or purge, refuses to start with the restricted KEK, and
  learns of erasures by an hourly sweep, inside the 24-hour propagation
  commitment the attestation states. See
  [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- **Deterministic encryption can be limited or switched off, not removed.**
  `determinism: "subject"` is what makes an enciphered column joinable, and it
  also lets a caller who can reach `/v1/encrypt` and read the lake confirm
  guesses at low-entropy values. `-deterministic-rate` (unlimited by default)
  and `-disable-deterministic-encryption` bound it; prefer
  `determinism: "none"` for any column that is not a join key
  ([THREAT-MODEL.md](docs/THREAT-MODEL.md#the-deterministic-encryption-oracle)).
- **Erasure is of keys, not of copies of wrapped keys.** It destroys the key in the
  vault's database, on its standby and in the index. A copy made before it (a backup,
  WAL, a disk image, an older data directory) keeps the wrapped DEK until it is gone.
  Whoever has such a copy and the KEK can still read that person's data, so do not keep
  one where the KEKs are, and count an erasure as complete when the copies made before
  it have aged out or been destroyed. The attestation speaks for the vault, not for them.
- **A subject with two keys** (after a link) encrypts the same value two ways,
  so never `GROUP BY` an enciphered column (ADR 0001 §3).
- **Not run in CI:** the load rig and build-rate measurement
  (`ARTIO_KEYRING_LOAD`, `ARTIO_KEYRING_BENCH_ROWS`).

## Install and run

```sh
go install github.com/xogtatech/artio-keyring/keyvault/cmd/artio-keyringd@latest
go install github.com/xogtatech/artio-keyring/custodian/cmd/artio-keyring@latest
```

Secrets are read from **owner-only files** named by `*_FILE` variables. That is
the form Docker and Kubernetes secrets (mount them 0400) and systemd
`LoadCredential=` produce. A file that group or other can read is refused at
startup, with one exception: root's own, of mode 0440 and with the service's group, in a directory that
only root can change. The service then reads its secret and cannot change it.

```sh
umask 077
openssl rand -hex 32 > /run/keyring/kek
openssl rand -hex 32 > /run/keyring/kek-restricted
openssl rand -hex 32 > /run/keyring/api-token

export ARTIO_KEYRING_DSN_FILE=/run/keyring/dsn   # postgres://…?pool_max_conns=256
export ARTIO_KEYRING_KEK_FILE=/run/keyring/kek
export ARTIO_KEYRING_KEK_RESTRICTED_FILE=/run/keyring/kek-restricted
export ARTIO_KEYRING_API_TOKEN_FILE=/run/keyring/api-token
export ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE=/run/keyring/capability

artio-keyringd -migrate
artio-keyringd -addr :18090 -tls-cert … -tls-key … [-client-ca …]
```

`-migrate` looks at the vault's database first, and stops at what is not the vault's. It compares each column,
constraint, index, trigger and rule of its tables with this release's own schema, and names whatever else the vault's
login made: a table, a view, a function, a schema, an extension. Whoever had that login can have left it. It runs with
the vault's rights, or keeps the keys of people who are erased, and a new password does not take it away. Each is named,
with the statement that removes it where that destroys no data. Nothing is changed, and a vault that is running goes on.
Find out whose it is first.

- The database is the vault's alone. A view for a report belongs to another login, which gets the right to read what it
  needs, and it is in a schema of that login's: in the vault's own schema nothing may be another's, as the vault could
  run a function there in the place of one of Postgres's. `-migrate` names the logins that have a right on the vault's
  tables. An index of your own on the vault's tables has no place.
- What a superuser made, an extension for example, is not looked at, but on the vault's own tables.
- The vault's login needs `CREATE` on its database, for the schema that it is compared with. As the database's owner it
  has that. The schema is made in a transaction and taken back.
- What was set for the login or the database (`ALTER ROLE … SET`) is not looked at; Artio's installer sees to that.
- Run it straight against Postgres, and not through a proxy that pools transactions (PgBouncer in that mode): it has a
  lock and a setting for its whole session.
- It waits for transactions that are open, and a forgotten one can hold it up for as long as it is there. This shows
  them, the oldest first: `SELECT pid, usename, application_name, xact_start, left(query, 80) FROM pg_stat_activity
  WHERE xact_start IS NOT NULL ORDER BY xact_start;`

**The plain variables** (`ARTIO_KEYRING_KEK`, `ARTIO_KEYRING_API_TOKEN`, …)
are refused by default. A variable is readable by anything that can read the
process environment: `/proc/<pid>/environ`, `docker inspect`, a crash reporter,
or an inherited child. A secret supplied only as `NAME` is a startup error that
names `NAME`, asks for `NAME_FILE` and names the opt-in; the variable is
removed from the environment even so. Setting both forms of one secret is
refused too.

**Opting in** to the plain variables is for where a file truly is not
possible: pass `-allow-env-secrets` to `artio-keyringd`, or before the command
to `artio-keyring` (`artio-keyring -allow-env-secrets status …`), or set
`ARTIO_ALLOW_ENV_SECRETS=1` (Artio Custody honours the same name). Each
variable is then accepted, removed from the environment once read, and warned
about once, naming it (never its value) and recommending `NAME_FILE`. The
kernel's copy cannot be removed. The pre-rename names (`KEYRING_*`) still fall
back, with a deprecation warning.

The older strict switch, `-require-secret-files` or
`ARTIO_REQUIRE_SECRET_FILES=1`, still parses and now restates the default; set
together with the opt-in, it wins. A value of either variable that is not a
boolean is a startup error.

**Out of reach:** a variable the Postgres driver reads for itself, such as
`PGPASSWORD`, never passes through this check and is neither refused nor
warned about. Put the password in the DSN file (or a `passfile=`) rather than
in `PGPASSWORD`.

| Secret | Variable (`_FILE` preferred) |
|---|---|
| Operational KEK, hex. Not with `-kek-set` | `ARTIO_KEYRING_KEK` |
| Restricted KEK, the same. Primary only: a read-only vault refuses to start with it (or its prior versions) set | `ARTIO_KEYRING_KEK_RESTRICTED` |
| Prior KEK versions during a rotation, `version:KEK` separated by commas or newlines | `ARTIO_KEYRING_KEK_PRIOR`, `ARTIO_KEYRING_KEK_RESTRICTED_PRIOR` |
| Bearer token for every data endpoint (unset refuses them all) | `ARTIO_KEYRING_API_TOKEN` |
| Capability for decrypt, identity, erasure, rotation, holds | `ARTIO_KEYRING_RESTRICTED_CAPABILITY` |
| Database DSN | `ARTIO_KEYRING_DSN` |
| Opt in to reading every variable above from the plain environment, warned about (not a secret; the flag `-allow-env-secrets` is equivalent) | `ARTIO_ALLOW_ENV_SECRETS=1` |

### KEKs in a KMS

In Vault, create a key for each KEK with Transit's defaults:

```sh
vault write -f transit/keys/keyring-operational
vault write -f transit/keys/keyring-restricted
```

**Never set `exportable` or `allow_plaintext_backup` on them, and leave
`deletion_allowed` false.** Either of the first two lets the wrapping key be
read out of Vault, after which the wrapped KEKs open offline again, and Vault
cannot turn either off once it is on. `key-set` warns about all three when the
custodian's identity may read the key (`read` on `transit/keys/<name>`); it does not need
to. Keep `update` on `transit/keys/<name>/config` from the custodians and the
daemons.

Four identities use them, each a directory with a `kms.env` that has the settings of
the KMS's own client, one `NAME=value` to a line; a value that starts with `@` is a
file beside it:

```sh
VAULT_ADDR=https://vault.example:8200
VAULT_CACERT=@ca.pem
VAULT_ROLE_ID=…
VAULT_SECRET_ID_FILE=@secret-id
```

| Identity | May | Where it is |
|---|---|---|
| The vault's | open with both KEKs' keys | on the vault host, in the key set |
| A custodian's | wrap with both KEKs' keys | on the custodian's machine; on the host for the length of a change |
| The approver's | wrap and open with a third key, the approver's | on the approver's machine, never on the vault host or with its operator |
| A read-only vault's | open with the operational KEK's key | on its host |

The vault's KEKs are then a **key set**: a directory with each KEK wrapped, which KMS
opens them, and the vault's identity for it. `artio-keyringd key-set` makes and changes
one, and the daemon runs on it with `-kek-set`:

```sh
# The approver, on their own machine. It prints who they are; the vault is tied to it.
artio-keyringd key-set approver-new -kms vault-transit -kms-key transit/keyring-approver \
  -identity ./approver -approver-key approver.key > approver.pub

# On the vault host, with the vault's present settings: its DSN and hex KEK files.
B=/etc/keyring/kms
artio-keyringd key-set init -base $B -kms vault-transit \
  -kms-key operational=transit/keyring-operational -kms-key restricted=transit/keyring-restricted \
  -identity ./vault -custodian ./custodian -approver "$(cat approver.pub)"
artio-keyringd key-set activate -base $B -prepared <the directory it printed>

# The daemon, without the variables of its hex KEKs:
artio-keyringd -kek-set $B/active/current -addr :18090 -tls-cert … -tls-key …
```

**Whose the key directory is.** Either the service's own account has it and gives the `key-set` commands, or root
does both. Then `$B` and all in it belong to root with the service's group, which reads and changes nothing
(`chown -R root:<group> $B; chmod -R u=rX,g=rX,o= $B`), and every directory above it is root's. Root's commands refuse a directory that another
account can change, and leave new sets with the same owner and rights. The files that a `*_FILE` setting, `RANGER_KMS_KEYTAB` or
`GOOGLE_APPLICATION_CREDENTIALS` names may stay the service's own, of mode 0400; `kms.env`, a CA and `krb5.conf` may not, nor
a credential file of Google's of the type `external_account`, which names another file. A
file in `kms.env` is named with `@`, beside it, or by its whole path. With Artio's installer, `estate.sh install`
sees to it. `-index` is different: its directory stays the service's, as the daemon writes there.

No row changes. Before it serves, the daemon tries each KEK on a sample of the rows
recorded under its version, refuses to start if it opens none, and logs a `kek check`
line for each kind and version.

The hex files still decrypt the table, so they have to go, with every backup of them.
First keep a second copy of `$B/active`, from then on the only form of the KEKs. Then
run `artio-keyringd -kek-set $B/active/current -match-hex-keks` with the variables of
the hex files: it opens each wrapped KEK now, compares it with its hex file, and exits
0 only if all of them match. When they are destroyed, record it with `key-set forgotten`:
until then no move to another KMS begins, as nobody has to approve what those files open.

**Moving to another KMS, or giving one up, needs the approver of the KMS in use.** The
request says on their screen what it is for; the vault goes on meanwhile, and can go
back with the new KMS gone. [ADR 0004](docs/adr/0004-a-vault-moves-between-kmss-with-approval.md)
has the steps, what the approval covers and what it does not.

For Ranger KMS, `-kms ranger-kms` and the names of 256-bit keys, with
`RANGER_KMS_URL=https://…/kms`, `RANGER_KMS_CACERT`, `RANGER_KMS_PRINCIPAL`,
`RANGER_KMS_KEYTAB` and `KRB5_CONFIG`. The policies each identity needs, and why
Ranger KMS should have its master key in an HSM, are in
[ADR 0003](docs/adr/0003-keks-are-wrapped-by-a-kms.md#ranger-kms).

For a cloud's KMS, `-kms gcp-kms`, `azure-keyvault` or `aws-kms`. The
settings, the identities and the exact rights of each are in
[docs/cloud-kms.md](docs/cloud-kms.md). The three are tested against simulated
servers and not yet against the real services. HashiCorp Vault takes
`VAULT_TOKEN_FILE`, AppRole or `VAULT_K8S_ROLE`.

- **The KMS is asked when a daemon starts and never again**, so an outage of it
  stops nothing that runs:

  | While the KMS is down | Primary | Read-only vault |
  |---|---|---|
  | Encrypt and decrypt for known subjects | works | decrypts |
  | New subjects | works | refused, as always |
  | Loads naming a retention class, investigations | works | refused, as always |
  | Erasure, links, purges, re-wrapping rows in a KEK rotation | works | refused, as always |
  | Its database fails over | follows on `SIGHUP` and goes on | decrypts, and stays read-only |
  | Start, restart, a new KEK version | waits for the KMS | waits for the KMS |

  A daemon started in an outage tries for 45 seconds, exits and is started again
  by its supervisor (systemd's `Restart=on-failure` with a `RestartSec` of a
  second or more never meets its start limit), so it comes up by itself once the
  KMS is back. One the KMS refuses exits at once.
- **`SIGHUP` moves a daemon to the database its DSN file now names**, after
  checking that it is this vault's and, for a primary, promoted. The KEKs stay in
  memory. Use it, and not a restart, when the database fails over.
- **Losing the KMS key loses the vault.** Nothing else opens the KEKs, so
  protect the key from deletion and back up Vault as you would the database.
- **A read-only vault** has a set of its own: a copy of `active/current` without the
  `restricted.*` files and with its own `identity`. No command makes one yet, and it has
  to be made again after a rotation or a move.
- **When the KMS key rolls over**, wrapped KEKs still open. `key-set rewrap` wraps them
  again under the new version.
- **A KEK rotation** is as before, except that `key-set add -kind operational -custodian …`
  makes the new KEK, which is never on a disk in the clear, and `key-set remove
  -key operational.1` takes the old one out at the end, once no row is under it. Under a previous KMS that is
  kept both are done in its set too, or neither is.

The operator CLI `artio-keyring` reads `ARTIO_KEYRING_URI`, and reads
`ARTIO_KEYRING_API_TOKEN` and `ARTIO_KEYRING_RESTRICTED_CAPABILITY` the same
way: `_FILE` by default, the plain variable only under the same opt-in.
`ARTIO_KEYRING_CA` names the CA file it verifies the vault with (the system's
roots otherwise), and `ARTIO_KEYRING_CLIENT_CERT` and
`ARTIO_KEYRING_CLIENT_KEY` the certificate and key files it presents, which a
vault run with `-client-ca` requires.

`ARTIO_KEYRING_URI`, and the Go client's `Endpoint`, are https: plain http is
refused, except to a loopback address (127.0.0.0/8, `::1`, `localhost`) under
`-allow-loopback-http` (the client's `Options.AllowLoopbackHTTP`) or
`ARTIO_ALLOW_LOOPBACK_HTTP=1`, for development, with a `PLAINTEXT LINK`
warning. Credentials in the URL are refused. The client's constructor
(`client.New`) enforces this itself, and refuses an `Options.HTTPClient` whose
`*http.Transport` sets `InsecureSkipVerify`. Neither follows a redirect, so a
`Location` header can never carry the token, the capability or a value to
another host. A rotation authorization is decoded
strictly: a misspelt key is refused, naming it.

Operational flags worth knowing:

- **Minting needs a synchronous standby.** Without one, new subjects get a
  retryable 503 and known subjects are still served. A standby counts once it has
  replayed something written after it connected, so one that is far behind, or
  whose replay is paused when the vault starts, has to catch up first.
  One 503 right after a standby reconnects is normal; send the request again. `make dr-up` builds a
  primary with a standby. `-skip-replication-gate` exists, is time-boxed, and
  is refused for ever once the vault has minted under replication.
- **So does every write a failover must not lose.** An erasure, a purge of
  retained copies, a KEK rotation, an identity link, a load naming a retention
  class (known subjects included) and an investigation get the same retryable 503 without a synchronous standby, and
  nothing is changed, attested or read. Otherwise losing the primary could
  promote a standby that still held a key its attestation called destroyed. The
  threat model lists what losing each would do.
  `-skip-replication-gate` covers these too, on the same terms; an attestation or
  investigation made under it carries `replication.confirmed_on_standby: false`.
  A vault running with no standby at all can do these only inside such a window.
- **Vaults that ran v1.6.4 or earlier and have links** may hold a person whose
  erasure would miss an identifier. After upgrading every vault process, run
  `deploy/identity/check.sql`; it changes nothing, and no rows means all is
  well. `deploy/identity/repair.sql` repairs what it finds.
- **Reading a linked person back.** A link leaves what was already written under
  the identifier's own key and puts new values under the master's. Either name,
  or any other linked to them, reads both: the value carries the id of its key.
  An investigation returns one key, the one retained for the name it is given,
  so ask for each name of the group (`artio-keyring status` lists them).
- **Pool sizing.** Each request holds one connection from `BEGIN` to `COMMIT`,
  so `pool_max_conns` should exceed the estate's concurrent callers.
  `-max-inflight` (by default the pool less two) bounds the requests served at
  once. Past that, requests queue for `-queue-wait` and are then refused with
  a retryable 503. The daemon warns at startup when the pool is below 128, or
  below `ARTIO_KEYRING_EXPECTED_CALLERS`.
- **Deterministic encryption** (`determinism: "subject"`) is an equality oracle
  for anyone who holds the token and can read the lake.
  `-disable-deterministic-encryption` turns it off, and `-deterministic-rate`
  with `-deterministic-burst` limit it per caller. See the threat model.
- **The mapped index** (`-build-index -index resolve.idx`, then `-index`) holds
  every live subject's wrapped DEK in 100-byte records. It is written 0600 and
  is to be handled like a backup. Never `rm` one: `-delete-index` overwrites it first, and a new build
  does so with the one before it.
- **Whoever is not in the index file** is held in memory at some 320 bytes each, and is read at every start: that
  is everybody who came since the last build. The daemon holds as many as fit: up to a quarter
  of the memory of the host or of its own limit, and only while a quarter is free
  (`-max-people-in-memory` sets a number). The others are asked of the database. That is
  slower, and nobody gets another key. The log of a start and `/readyz` warn when there was no memory for
  somebody. `artio_keyring_index_people{where="database"}` says how many are asked for there, for want of
  memory or because they were linked. The number goes down as they are asked for while there is room
  again. The cure is a build, and a start with it. Where several daemons serve from one file, the numbers are
  approximate: each counts what it hears of, and looks every ten minutes at what the others did to the file.
- **Whoever was erased, or linked since the build,** needs no memory at a start: their record in the file is
  zeroed and the database answers. Erased people are remembered while there is room, at some 125 bytes each,
  as that saves a query. Two kinds always are: those of the last ten minutes, and, where the daemon cannot
  write the file, whoever has a record in it. So let it write its file. What a daemon hears of while it
  runs, it remembers until its next start.
- **How little memory a daemon can do with:** the index file is locked in memory too, so allow its size, some 100 MB for
  each million people, and 150 MB more. Without a file 128 MB are enough for a start, whoever is asked of
  the database. A build needs more: 2.5 million people took between 256 and 512 MB.
- **Build it each night, after the clean-up has ended:** `-build-index -when-it-pays -index <file>` on each host with
  the primary's DSN. It builds when a tenth of the people are not in the file or a tenth of its records are
  empty, after erasures and links, and otherwise ends at
  once, also while a clean-up is at work. A daemon that runs keeps the file it has until its next start.
- **KEK rotation:** `artio-keyring rotation` shows what is under each version of each KEK, and
  `artio-keyring rotate -from N -authorization approved.json` moves the subjects' keys off the
  operational one. The copies retained past an erasure are under the **restricted** KEK, which
  rotates by itself: `rotate -kind restricted -from N`, with an approval of its own whose
  `Vault` is `<vault>/restricted` (`/restricted` for a daemon, which has no name). The
  approval is a merged pull request. Retire a prior KEK only when `rotation` shows no row
  under that version **of that KEK**: an erased person's retained copy is opened by nothing
  else.
- **Erased keys in Postgres's files:** an erased key is gone for every query, and its bytes stay in
  the table's files and the log until they are written over. `artio-keyringd clean` does that on both
  hosts, and records for each erasure when it was proved to be gone (ADR 0005). Run it once a day,
  after the day's erasures, on **both** hosts at about the same
  time; each finds out what its part is.

      artio-keyringd clean -data-dir /var/lib/postgresql/17/main \
        -local "host=/var/run/postgresql dbname=keyring" -owner-dsn-file /etc/keyring/owner-dsn \
        -primary-dsn-file /etc/keyring/clean-dsn

  It runs as the account that Postgres runs as. It exits 0 when nothing waits, and 3 when something does;
  its log says what, and `clean_run.why`, but for a run while no standby is in sync: that one writes nothing at all. It needs:
  - in `postgresql.conf` on each host, behind every other line that sets `wal_keep_size` or
    `wal_recycle`: `include_if_exists = '/run/artio-keyring-clean/postgresql.conf'`, and that
    directory, writable for that account. Neither setting may be made with `ALTER SYSTEM`.
    A run that is killed leaves that file, and the server keeps no log beyond its slots' until the
    next run or a restart of the host: look for it when no run is at work;
  - a DSN of each host's own database for the login that owns the vault's tables, which is the daemon's.
    Every table is read and written with its rights, so it must be no superuser. Over the socket it needs no
    password: a line `local keyring <login> peer map=<map>` in `pg_hba.conf`, and `<map> postgres <login>` in
    `pg_ident.conf`;
  - one synchronous standby with a replication slot, and no other slot. It has to go on with its log: after 30 minutes
    without that, as with somebody who reads there for long or a `recovery_min_apply_delay` above it, a run ends as pending;
  - a server that is the vault's alone: another database, or a table of anybody else's in it or in
    `postgres`, keeps every erasure waiting until it is dropped. After a restore that is the database set aside,
    which can be the only good copy: drop it only once the vault is right and nobody needs that one any more;
  - on the standby's host, a DSN of the primary for a login that may do one thing, over the
    address that the replication comes from:
    `GRANT EXECUTE ON FUNCTION clean_answered(bigint, int, text, text, pg_lsn, jsonb) TO <login>`,
    and `REVOKE TEMPORARY ON DATABASE <vault> FROM PUBLIC`.

  Each daemon with `-index` has to be running: it cleans its file and says so. Every server and index file
  that was ever seen is asked for in each later run: **after a failover the old primary, and a standby
  that was made anew.** Delete an index file with `-delete-index`. When the server is lost for good, or its old directory or
  the file deleted, say so on the primary's host: `clean -owner-dsn-file ... -forget server:<name> -by <who>`, or `-forget index:<name>`; `why` has
  the names. The evidence says that it relied on that, and on whom.
  **An index file that the vault does not know of,** copied to where it is or from an image of a host: its daemon makes it
  known at its start. While no standby is in sync it cannot, nor when it serves a standby, and leaves a note on its host,
  for which whoever installs the host makes `/var/lib/artio-keyring-notes` (`-index-notes` for both): root's, with
  `daemon` in it, which is the daemon's account's, and `clean`, which is Postgres's, all of mode 0755. `clean` gives no
  evidence while there is such a note and its daemon does not answer. `-delete-index` takes the note away with the file.
  Without that place, or with the database on another host, the daemon removes such a file and reads everything from the
  database. **A file that no daemon has opened yet is known to nobody.** Nor does `clean` see
  one on a disk that is not mounted: it looks as if it were gone, so mount the disk before the next run, or start its daemon.
  **When a host is cloned or put back from an image,** before anything of Artio runs on it: give it another name than the
  first one, and run `artio-keyringd -index <file> -delete-index` there and remove `<file>.name`. Then start its daemon, and
  build its index with `-build-index`. Two hosts with one name and the index file at one path are told apart only while both
  daemons are connected to the same server; with one on each server they are not, and one's word then counts for both.
  **When a host gets another name** its index file counts as another one. `clean` then waits for the one with the old name
  and says which `-forget` ends that, once no disk is left that has it.
  **At the upgrade** build each index file anew with `-build-index`, or delete it with `-delete-index`: nobody knows of one that
  an earlier release left and no daemon opens. A vault restored from a dump asks for the servers that
  the dump is from.
  **Encrypt the disks of both hosts.** The date speaks of files, and not of a disk's free blocks, where deleted
  and overwritten contents can stay.
  For somebody with a retained copy the date says that no other form of the key is left; the copy stays
  until it is purged.
- **A KEK that is not there:** at every start the daemon looks for rows under a KEK it was not
  given, and logs `kek check: MISSING` with the kind, the version and how many. It serves the
  rest. `-check-keks` ends with an error for it, `-match-hex-keks` with status 3 when everything
  that is here matches, `/readyz` has it under `warnings`, and
  `artio_keyring_missing_kek_versions` counts such versions.
- **A KEK that is here and opens nothing:** the one in use ends the start. So does a prior one, unless
  what is under it is what a rotation tried and left as damaged. Then the vault serves the others,
  `/readyz` has a warning, and `artio_keyring_wrong_kek_versions` counts it. The log of the rotation names
  the people: erase them, purge the copy, or bring the row back from a backup, and the KEK can go.
- **What a start could not find out in two seconds** (`kek check: NOT CHECKED`) it asks again beside its work:
  `artio_keyring_kek_questions_open` is 0 when all is known. `-check-keks` waits for it, and ends with 4 when
  it does not get to know. After a rotation of a large vault that is a sign that no `VACUUM` could
  clean up, because of an old transaction.

## Authorised reads

`/v1/decrypt` opens values for whoever holds the API token and the restricted
capability: shared secrets, right for an operator, and silent about who asked
or why. An engine reading identities back (artio-etl, a Spark job, a notebook)
uses `POST /v1/reveal/decrypt` instead, and holds no vault secret at all:

```
POST /v1/reveal/decrypt
Authorization: Bearer <workload identity token>
{ "purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
  "query_id": "run-20261219-0001",
  "subjects": ["customer:1", "customer:2"], "values": ["enc:…", "enc:…"] }

200 OK
{ "values": ["ada@example.test", "grace@example.test"] }
```

`artio-keyringd -reveal-policy policy.json` routes it. The token is an RS256
JWT from an issuer the policy trusts (Artio Orchestra's per-run issuer, a
Kubernetes projected service-account token), addressed to `artio-keyring`
(`-reveal-audience`); its `sub` is the principal a grant names. The values
open only when a grant covers the principal, the purpose, the column and the
class, within its per-request ceiling, its volume per window and its
lifetime; a bulk grant names two approvers. A refusal says which term failed
(`identity`, `no-grant`, `purpose`, `column`, `class`, `expired`,
`request-limit`, `volume`, `bulk`, `failures`, `rate` as 429 with
`Retry-After`, and for an export `recipient` and `approval`). A grant may carry `rate_per_second`
and `burst`; Keyring applies them when present and does not require them.
A grant may reveal at most `bulk_above` values in the clear through this
route in its window, whatever the runs, tokens or replicas, and one run (the
identity token's `run_id`, else its `jti`, else its `sub`) at most
`bulk_above` in all; past either it is 403 `bulk` and the values leave only
through the sealed export. The window slides: it is kept as 64 slots of
`window`/64 and a request counts the current slot and the 64 before it, so
there is no boundary at which a grant can take `max_rows` twice. The window
is kept on the vault database's clock, never on a replica's: a replica whose
clock runs ahead cannot prune values still inside the real window, and one
whose clock runs behind cannot make its charges age out early. A grant's
window only lengthens: the first charge fixes it, a policy that lengthens it
lengthens enforcement at once (values already charged count toward the
longer window, and a charge the longer window refuses still lengthens it),
and one that shortens it is held to the longer window, so replicas with
different policies charging the same grant in turn never reset or prune
what it has used. To shorten a grant's window, give the grant a new `id`. A
`window` is at most a year and a day (8784h); a longer one is refused when
the policy loads (`reveal.ErrWindowTooLong`). An erased
subject is 410 and a subject the vault never protected is 404, with no
values: nothing is returned in place of what cannot be read. Those answers
are the grant holder's: a caller holding no grant gets 403 `no-grant`
whatever the subjects. A request that reveals nothing is refunded (its
values go back to the window slot it was charged in, even if the window has
lengthened since, while that slot is in the window, and to the clear count
and the run; the rate bucket is not refunded), and values that failed because of the request (erased or
unknown subjects, values that do not open) count toward the grant's
`max_failed_rows` per window (default its `max_rows_per_request`), past which
the grant is 403 `failures` until they age out. A reveal holds its subjects'
rows (`FOR SHARE`) until it has answered, and an erasure locks them, so an
erasure waits for reveals in flight and no value is revealed after its
subject's `erased_at`; a read-only vault, which cannot lock its standby's
rows, sees the erasure as the standby replays it. `column` is printable text
of up to 256 bytes and `query_id` and `recipient_name` up to 128 (400
`malformed` otherwise); every string on the audit line is capped.

When an answer is lost on its way, the grant has been charged for it. So a client may
number a request, `X-Reveal-Batch: <a random text of up to 128 bytes>`, and send the same
number when it asks again. Within ten minutes of the charge the repeat takes nothing
from the grant's window, its `bulk_above` or the run; the rate it does take from. It is the
same request only if it has the same subjects and values in the same order, purpose, column and
class, and comes from the same run under the same grant: the number opens nothing else.
A request that was refunded is charged at its next try. Where a repeat was let through
and the first try fails only then, nothing is given back: charged too much, never too
little. The audit line of a repeat has `"repeat": true`. Artio ETL numbers its
requests from v1.7.6 on. A sealed export is not numbered.

Each request, allowed or refused, is one `"msg":"reveal"`
line on the log with `op` (`decrypt`, `check` or `export`), the principal, purpose,
column, class, grant, run and query ids and counts, and never a subject or a
value.

An engine can ask whether it holds a grant before it schedules a run:

```
POST /v1/reveal/check
Authorization: Bearer <workload identity token>
{ "purpose": "kyc-review", "column": "raw.customer.email", "class": "pii" }

200 OK
{ "allowed": true, "grant": "kyc-review-2026q4", "principal": "risk/kyc-review",
  "purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
  "not_after": "2027-01-01T00:00:00Z", "max_rows": 50000, "max_rows_per_request": 10000,
  "remaining": 48000, "approvers": 0 }
```

It is routed beside `/v1/reveal/decrypt` when a reveal policy is loaded and
takes the same identity token. It matches as a reveal does (the token's purpose
binding, the principal, purpose, column, class and the grant's lifetime) and
opens and charges nothing: no volume, no rate, no per-request ceiling.
`remaining` is `max_rows` less what the current window has used; `approvers`
counts the grant's distinct approvers other than its principal. A refusal is
401 `identity`, 403 with `reason` and the closest `grant` (empty when the
principal holds none), or 400 `malformed`; each check is one audit line with
`op` `check`.

Values in bulk leave sealed, in Artio Custody's export format:

```
POST /v1/reveal/export
Authorization: Bearer <workload identity token>
{ "purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
  "query_id": "vendor-20261220", "subjects": ["customer:1", "..."], "values": ["enc:…", "..."],
  "recipient_key": "<hex MLKEM768-X25519 public key>", "recipient_name": "kyc-vendor",
  "ttl_seconds": 86400 }

200 OK
Content-Type: application/octet-stream
Trailer: X-Rows
<sealed artifact>
```

The artifact is HPKE-sealed to the recipient's public key; nothing in the
platform can open it. The grant must name that key in `recipients` (the hex
key, or `sha256:` and the hex SHA-256 of its bytes); any other key is 403
`recipient` before anything is charged or opened. The manifest and the audit
line name the recipient by that key's fingerprint; `recipient_name` is an
optional label, logged as `recipient_label`, which decides nothing. Above
`bulk_above` values the grant must name two approvers other than its
principal (403 `approval`), and they go on the artifact's manifest; a grant
without two approvers may export at most `bulk_above` values per window in
all, so repeated exports at or under it are refused `approval` once they add
up past it. The grant's volume window is charged
with the whole export; the per-request ceiling, the rate and the run count do
not apply. Every value is opened once before anything is written, so an erased
or unknown subject, or a value that does not open, fails the request with its
status rather than a short artifact. Row *i* is value *i*, JSON-encoded. The
recipient makes the key pair and opens the artifact with the CLI, which needs
no vault:

```sh
artio-keyring export-keygen -pub recipient.pub -priv recipient.key
# prints {"recipient_key": "<hex>", "fingerprint": "sha256:..."}
artio-keyring export-open -in export.sealed -priv recipient.key > values.ndjson 2> manifest.json
```

The grant counters (each grant's sliding window of values revealed, in the
clear, exported and failed, its rate bucket, each run's count toward
`bulk_above`) are rows in the vault's Postgres (`reveal_grant_span`,
`reveal_grant_slot`, `reveal_grant_rate`, `reveal_run_count`, in the schema
`-migrate` applies).
Every replica charges the same rows and a restart resumes them; a charge
holds a transaction-scoped lock on its grant while it checks every ceiling
and charges them, and a request refused by one ceiling charges none. A
ceiling of zero is refused, never read as "no ceiling". When the counters
cannot be reached the request is 503 `state` and nothing is opened.
Replicas need synchronised clocks for token expiry; the grant counters are
kept on the database's clock.

The policy file has the same format as Artio Custody's gateway, so one file
can serve both vaults, `bulk_above` included; it is decoded strictly, an
unknown key refused at startup. The design is
[artio-ingest ADR 0004](https://github.com/xogtatech/artio-ingest/blob/main/docs/adr/0004-the-reverse-path.md).

```json
{
  "issuers": [{"issuer": "https://orchestra.example/identity", "jwks_file": "jwks.json"}],
  "grants": [{
    "id": "kyc-review-2026q4", "principal": "risk/kyc-review",
    "purposes": ["kyc-review"], "columns": ["raw.customer.email"], "classes": ["pii"],
    "max_rows_per_request": 10000, "max_rows": 50000, "window": "24h",
    "rate_per_second": 5000, "not_after": "2027-01-01T00:00:00Z",
    "recipients": ["sha256:3f6c...e1"]
  }],
  "bulk_above": 10000
}
```

## Invariants the database enforces

The service is the thing most likely to be wrong, so the constraints live in the
schema:

- **An erased subject holds no operational key** — `subject_erased_holds_no_key`.
- **Erasure is not reversible** — `subject_no_resurrection_trg` refuses any
  update clearing `shredded_at` or re-issuing a key, whatever the service does.
- **A link needs an authority and a reference** — a merge changes whose data an
  erasure destroys, so someone is accountable for having asserted it.

```
$ psql -c "UPDATE subject SET shredded_at = NULL WHERE subject_id = 'MC:70400'"
ERROR:  subject MC:70400 was erased at 2026-08-30 22:46:51+00; erasure is not reversible
```

## Checks

```sh
make test-db && make test   # Postgres on :5455, then every module
ci/check.sh                 # gofmt, vet, build, go test -race over every module
FUZZTIME=5m ci/fuzz.sh      # each fuzz test for five minutes; CI gives each ten seconds
```

`ci/check.sh` needs network access to the Go module proxy (the modules
`go.mod` pins, and the toolchain it names if the local Go is older); for an
air-gapped run, fill the module cache first and run it with `GOPROXY=off`.
It also reads artio-ingest's `docs/proxy-conformance.json` from
raw.githubusercontent.com to compare `testdata/proxy-conformance.json`
against; without that access the step fails rather than passes.

CI (`.github/workflows/ci.yml`) runs `ci/check.sh` on every push and pull
request, against PostgreSQL 17 and 18, with `ARTIO_KEYRING_TEST_DSN` set so
the store and API tests run rather than skip.

## Layout

| | |
|---|---|
| `core/subjectkey` | the KEK sets, and wrapping keys under them |
| `core/envelope` | the `enc:<key id>:<…>` value format |
| `core/shardidx` | the resolve index as a mapped file: identifiers and fixed-width wrapped-key records |
| `core/rotation` | whether an approved pull request permits a rotation |
| `core/hygiene` | the memory protections a process holding keys applies |
| `core/pgschema` | the schema, embedded so it cannot drift from the binary |
| `core/secretenv` | secrets from owner-only `*_FILE` files, or the environment |
| `kms` | keys that only a KMS can open: one provider for each KMS, and what uses them (a module of its own) |
| `keyvault/pgstore` | the store, the replication gate, and the rotation |
| `keyvault/api` | the wire surface |
| `keyvault/cmd/artio-keyringd` | the daemon |
| `client` | a separate module, so a pipeline does not link the database driver |
| `custodian` | the operator's CLI |

## Observability

artio-keyringd logs JSON to stderr with a `request_id` on every line — and a
`trace_id` when `OTEL_EXPORTER_OTLP_ENDPOINT` is set — and echoes the id
to callers so a client can hand it to an investigator. `-admin-addr`
opens a listener with `/metrics`, `/live` and `/ready`; `/ready` names
the component (`index`, `database`, `kek_coverage`) that keeps the vault
out of rotation, while `/readyz` on the API keeps its fuller report. The
API also answers `/live` and `/ready` under those names.

The counters are the product's own: `artio_keyring_values_total` by operation,
`artio_keyring_keys_minted_total`, `artio_keyring_erasures_total`,
`artio_keyring_keys_destroyed_total`, `artio_keyring_keys_rewrapped_total` and
`artio_keyring_refusals_total` by reason, alongside the request metrics by route.
The instrumentation is `artio-ingest/artio-obs` (no dependencies beyond the
standard library), required by version; the stack that receives all of it is
`artio-ingest/deploy/observability`.

## Links

- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): who can decrypt, the read-only vault, the oracle
- [SECURITY.md](SECURITY.md): reporting a vulnerability
- [docs/adr/](docs/adr/): architecture decisions
- [docs/history/design-notes.md](docs/history/design-notes.md): design reasoning and measurements, as first written

## Platform releases

This repository keeps its own semver releases. Artio is also released as one
platform, tagged on [artio](https://github.com/xogtatech/artio): `v1.0.0`
for GA, `v1.0.0.100` for its first service pack, `v1.0.0.101` for that
service pack's first cumulative hotfix. Every artifact of one platform drop
carries `<this repository's version>.<platform>.<service pack>-<build>`, the
way Cloudera Runtime's hadoop-common `3.1.1.7.3.1.700-158` does: v1.5.0 in Artio 1.0.0 GA, build 1, is `1.5.0.1.0.0.0-1`.
`artio-keyringd -version` and `artio-keyring -version` print it,
stamped at link time into `main.version` by the estate release.
The build number and every part's release are in the umbrella's
`platform.json`; `scripts/platform.py` there prints each full version.

## Licence

**Business Source License 1.1**, converting to Apache-2.0 four years after each version's first public release. You may
read the source, audit it, modify it, and run it anywhere for development,
testing and evaluation. Production use is free for an organization that,
with its affiliates, has fewer than 50 employees and less than US$50 million
in annual revenue, including processing its customers' data; any other
production deployment needs a commercial licence from Xogta Technologies
Limited. No one may offer it to third parties as a hosted service under the
grant.

One licence for the whole repository, deliberately. A per-package split reads
well and is a maintenance tax: every new package becomes a decision, and the
first one filed under the wrong heading is a licensing defect nobody notices
until it matters.

For software whose central claim is that a key has been destroyed, being able
to read the code that destroys it is the point. That is what source-available
buys, and it does not require giving away the right to resell it.

All intellectual property rights are owned by Xogta Technologies Limited. See
[LICENSE](LICENSE) and [NOTICE](NOTICE).
