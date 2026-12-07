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

## Why it is not part of Artio Custody

Artio Custody tokenises cardholder data, and there a mapping must **never** be lost: a
PAN whose token mapping is gone cannot be recovered by backfill, because the
mapping never existed anywhere else.

Artio Keyring's job is the opposite — a key must be destroyable and stay destroyed.
One codebase where deletion is simultaneously forbidden and mandatory is one
that will eventually get it wrong. [ADR 0001](docs/adr/0001-artio-keyring-is-a-separate-product-from-artio-custody.md)
records the reasoning, and the three defects that made the case.

## The identity problem, which is the hard part

Source systems mint their own identifiers. The mainframe knows someone as
customer 400; the claims database knows them as patient 1234. Nothing connects
those numbers, and MDM usually resolves them *after* both loads have landed.

Artio Keyring takes that as the normal case rather than an exception:

```
$ artio-keyring link -subject mainframe:400 -master MC:70400 \
    -authority MDM -reference MDM-2026-4471
mainframe:400 -> MC:70400
  one identity: MC:70400, mainframe:400
  existing ciphertext is unchanged; nothing was re-encrypted
```

Existing data stays under the key that wrote it. New data mints under the
master's key. An erasure destroys every key in the group. The alternative —
re-keying on merge — means rewriting every file the ciphertext reached, which
for a warehouse nobody will authorise.

**The cost, stated plainly:** once a person holds two keys, the same value
encrypts differently under each, so `GROUP BY` on that column splits them in
two. Never aggregate on an enciphered column. Group by the identifier, which is
in the clear. A column that genuinely is a grouping key across people should be
pseudonymised, not encrypted — ADR 0001 §3 has the table.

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

## Running it

```sh
make test-db                      # a throwaway Postgres on :5455
make test                         # core, then the store against that database

export ARTIO_KEYRING_DSN='postgres://…'
export ARTIO_KEYRING_KEK=$(openssl rand -hex 32)
export ARTIO_KEYRING_KEK_RESTRICTED=$(openssl rand -hex 32)
export ARTIO_KEYRING_API_TOKEN=$(openssl rand -hex 32)
export ARTIO_KEYRING_RESTRICTED_CAPABILITY=…

artio-keyringd -migrate                # apply the schema
artio-keyringd -addr :18090
```

Before release the product was called Keyring. The daemon was `keyvaultd`, the
CLI was `keyring-custodian`, and the variables had no `ARTIO_` prefix. The old
variable names still work: an unset `ARTIO_KEYRING_X` falls back to
`KEYRING_X`, with a one-line deprecation warning on stderr. The fallback will be
removed in a later release.

`ARTIO_KEYRING_API_TOKEN` is required. Without it every data endpoint refuses,
including `/v1/encrypt`, and the daemon says so at startup. Callers present it
in the `authorization` header — `artio-extract` reads it from
`ARTIO_KEYRING_AUTH`, and the two must hold the same value.

It is separate from `ARTIO_KEYRING_RESTRICTED_CAPABILITY`, and the two answer
different questions. The token decides who may reach the vault; the capability
decides who may read identity back out of it. A pipeline that only protects
data holds the token alone.

Writing needs the token as much as reading does, which is worth saying because
`/v1/encrypt` looks like the harmless direction — no plaintext comes back, no
key ever leaves. But with `determinism: "subject"` the ciphertext is a function
of the subject's key and the value alone, so the endpoint will tell any caller
whether a value they name would produce a ciphertext they have already seen.
The ciphertexts live in the customer's lake, which is the point of the product,
so an unauthenticated encrypt endpoint hands a low-entropy column to anyone who
can reach the port — without their ever calling `/v1/decrypt`. That is a
property of deterministic encryption rather than a defect in it: the answer is
to decide who may ask.

Both KEKs come from the environment and never from a flag — a flag is in the
process list. A KEK generated at boot would make every key written by the
previous process unreadable, so the daemon refuses to start without them.

Minting is gated on synchronous replication; resolving is not. With no standby,
new subjects get a retryable `503` and known subjects are still served.

`make dr-up` builds a primary with a real synchronous standby, which is the
only configuration in which Artio Keyring will mint.

### Sizing the connection pool

**The pool must exceed the number of concurrent callers.** Set it in the DSN,
`ARTIO_KEYRING_DSN='postgres://…?pool_max_conns=256'`; without it pgx takes
max(4, NumCPU). Concurrent callers is every client's in-flight key requests
added up — for Artio Ingest, source boxes × `-keyring-concurrency` (the installer's
`XOGTA_KEYRING_CONC`), so 6 × 16 = 96 on the 11-box estate, which installs
256 for headroom.

A request holds exactly one connection from `BEGIN` to `COMMIT`, and the
replication gate runs on that same transaction. It used to borrow a second
connection for the gate while holding the first, which made the rule 2× and
the failure a hang rather than a slowdown: past pool/2 concurrent minters every
connection was "idle in transaction" waiting for another (896 callers against
a pool of 600 on 25 Sep). A pool smaller than the callers now only queues them.

artio-keyringd warns at startup when `pool_max_conns` is below 128, or, when
`ARTIO_KEYRING_EXPECTED_CALLERS` is set, when it does not exceed that number. Count
the Postgres side too: `max_connections` must cover the pool of every
artio-keyringd process plus the operator.

### Skipping the gate

You can mint without a standby, but not easily, because the failure mode is not
someone deciding to run without DR — it is doing so for an afternoon and going
home. Four things must hold at once:

1. `-skip-replication-gate "<reason>"`, so the why is in a log.
2. `ARTIO_KEYRING_ACCEPT_UNREPLICATED_KEYS` set to the full sentence *"i accept that
   keys minted now may not survive a failover"* — a sentence rather than a
   boolean, naming the consequence rather than the setting, so it cannot be
   copied out of a runbook unread.
3. A window, `-skip-replication-gate-for` (default 1h, maximum 12h). When it
   lapses, minting pauses again on its own.
4. **This vault must never have minted with a standby in sync.** Once it has,
   the skip is refused for ever:

```
pgstore: the replication gate cannot be skipped here: this vault has minted
under synchronous replication since 2026-08-30T19:20:19-04:00.
The estate already holds keys that would survive a failover; minting keys now
that would not, mixed in with those, is indistinguishable to everything
downstream.
Restore the standby instead
```

That ratchet is a row in `vault_state` with a trigger refusing to clear it, so
it is not a flag the service can be argued out of. Keys minted inside a skip
window carry `minted_unreplicated`, so the fact travels with the key rather
than living in a log that was rotated away.

## How a resolve is served

Keys are resolved from an in-memory index and only minted through Postgres —
the shape Artio Custody uses, whose logs read `resolved_from_db=0` on essentially
every batch. The index is rebuilt by a full scan at startup:

```
resolve index: 12000000 live, 0 erased, 12000000 wrapped keys, 12000000 sightings, loaded in 8.608s
```

The whole artio-keyringd process then held 0.82 GB of RSS: 68 bytes per
subject in decimal GB, 73 if the figure was GiB. That is process RSS, not the
size of the index.

That scan is what a vault with no built file does. At 259M subjects holding
every wrapped key in the Go heap cost 540-625 bytes a subject, took twelve
minutes to load, and capped minting near 100k rows/s because each new subject
was inserted into those maps under a lock. So a vault can instead point
`-index` at a **mapped file** (`artio-keyringd -build-index -index resolve.idx`
writes it from one REPEATABLE READ snapshot):

- the file holds, per live subject that is its own canonical, a 100-byte
  record: the wrapped DEK exactly as the row holds it, its KEK version, its key
  id, and a 64-bit bitmap of the datasets it has been sighted in (the first 64
  the build meets; sightings in any other dataset are answered by the delta and
  the database). Loading is an open, a header checksum and a read of whatever
  came after the file's watermark, with the kernel owning residency;
- reads consult the **delta** (post-watermark subjects, tombstones, the few
  records known to be wrong) first and the file second, with no lock on the file;
- writes go to the delta only, so a mint never touches a structure the size of
  the estate. Three things reach the file because they must outrun it: an
  erasure zeroes the subject's record, a rotation rewrites it in place, and a
  link, an unwrap failure or an unwritable file marks it stale so the row is
  read instead;
- a file written by an earlier version still opens, and its keys are read from
  the table as before.

**Where key material exists.** A subject's wrapped DEK is in the database row,
in the database's WAL and backups, and in this file. All three hold the same
ciphertext under the same KEK, never a plaintext DEK, and all three clear on
the existing 30-day shred schedule: the erasure nulls the row and zeroes the
record, and the WAL and backups age out. The file is written mode 0600 and
should be handled like a backup. The process locks its pages
(`mlockall(MCL_FUTURE)`), which locks the mapped file too, about 100 bytes a
subject; size `RLIMIT_MEMLOCK` for it.

Readiness no longer scans the estate: `database` is a `SELECT 1`, and
`kek_coverage` reads a snapshot refreshed every 60 s.

It carries the warning Artio Custody's shard code carries: **a correctness
dependency, not a cache.** A false "this subject is new" there costs a
duplicate token; here it costs a duplicate key, and every row already written
under the first becomes unreadable.

What Artio Custody never has to solve is deletion. Its mappings are never removed, so
its lookup structure can be append-only. Artio Keyring exists to remove them, so:

- an erasure lands as a **tombstone, not a deletion** — absence means "ask the
  database", erasure means "refuse", and conflating them is how an erased
  person is issued a new key;
- erasures and merges are announced on Postgres `LISTEN`/`NOTIFY`
  (`artio_keyring_shred`, `artio_keyring_link`) inside the transaction that makes them, so
  a rolled-back erasure announces nothing;
- **every reconnection re-syncs from the database** rather than resuming. A
  listener that was not listening cannot know what it missed, and the window it
  must cover opens when the index was *loaded*, not when the listener attached.

The asymmetry is deliberate. A stale "new" is backstopped by the upsert, which
resolves to the existing key. Nothing backstops a stale "live", so that is the
one the design spends its effort on.

### Erasure propagates within 24 hours

That is the commitment, and it appears in the attestation:

```json
"propagation": {
  "in_force_everywhere_by": "2026-09-01T06:55:35Z",
  "note": "The key is destroyed in the vault at erased_at. Every vault process
           stops issuing it by the time above — typically within a second,
           guaranteed within the stated window whether or not any notification
           is delivered."
}
```

Stating a day rather than claiming immediacy is the stronger position, for
three reasons.

An attestation that implies instantaneous effect is making a claim no
distributed system can keep, and the first person to find the millisecond gap
finds it in a document signed by the estate. A bound can be kept.

It makes the transport an optimisation rather than a dependency. `LISTEN`/
`NOTIFY` lands an erasure in milliseconds; a **periodic sweep at a quarter of
the SLA** asks the database directly, so three consecutive sweeps can fail and
the commitment still stands. The promise holds if notifications never arrive at
all — which is what `TestSweepAppliesErasuresWithoutAnyNotification` requires.

And it is far inside what regulation asks. GDPR Article 17 is "without undue
delay"; a day is not a delay anyone has to explain. The vault beats it by about
five orders of magnitude, and the margin is margin rather than uncertainty.

## Decrypting in the cloud without putting key issuance there

Both vaults stay on-premise. What a cloud region needs is not the ability to
create keys — it is the ability to read data already encrypted, which is a
different and much smaller thing.

The split follows the work rather than the deployment:

- **Encryption mints.** That is a write, it needs the primary, and it is gated
  on synchronous replication. It belongs where ingestion runs.
- **Decryption resolves.** That is a read, and reads are what a standby is for.

So a cloud region gets a **read-only vault on a second standby**. It resolves
keys that already exist and refuses everything else:

```
role: READ-ONLY — serving a standby. Keys already issued can be resolved;
      minting, erasure, linking and purging must go to the primary

resolve mainframe:42        200   dek-0Gprnq-SnGqv   (identical to the primary)
mint    mainframe:99999999  403   names the subjects that hold no key
erase   mainframe:42        403   "must be done at the primary"
```

The role is **detected from the database, never configured**. A flag saying
"primary" against a standby fails every write at run time with an error nobody
can action; "read-only" against a primary silently refuses erasures the estate
believes it performed.

A compromise of a cloud vault therefore yields the keys it holds and no power
to issue more or destroy any. It also records nothing: dataset sightings are
established at ingestion, and skipping that write is what makes a pure resolve
possible on a standby at all.

Where an estate decides decryption is always interactive rather than batch, the
same read-only role serves an API from the primary instead, and the trade
becomes a WAN round trip per decrypt against replicating key material into the
region — which is a choice worth making explicitly.

### Why the 24-hour commitment is what makes this work

`LISTEN`/`NOTIFY` is **not carried across streaming replication**. A vault
attached to a standby will never be told about an erasure, however long it
waits. What does cross is the data: `shredded_at` is an ordinary column and
replicates like any other.

That would be a problem for a design claiming immediate propagation. Against a
stated bound it is simply arithmetic:

| layer | bound | margin |
|---|---|---|
| WAL replication to the standby | **5–29 ms** measured under load | — |
| read-only vault sweep | **1 hour** | 124,000× |
| stated propagation SLA | **24 hours** | 24× |
| statutory window (GDPR Art. 12(3)) | **30 days** | 30× |

Each layer has orders of magnitude over the one it has to satisfy. A read-only
vault sweeps at a twenty-fourth of the SLA rather than a quarter, because there
the sweep is not a safety net — it is the entire mechanism, and the interval is
the time a cloud region would go on decrypting data the estate has attested to
destroying.

None of this needs cross-region synchronous anything, and none of it depends on
a notification arriving. That is the whole benefit of having committed to a
bound rather than to immediacy.

## Rotating the KEK

The KEK wraps every data encryption key in the estate. Rotating it re-wraps
them all; it does not change a single DEK, so nothing already encrypted becomes
unreadable. It is the widest operation this vault has, and it is approved before
it runs.

### It does not stop the vault

A rotation of ten million keys takes time, and for its length the estate is not
uniform: some rows are wrapped under the old KEK and some under the new. The
vault therefore holds several versions at once. The current one wraps everything
new; every version it holds opens what that version wrapped; and each row
records which version wrapped it.

    ARTIO_KEYRING_KEK          the current key, at -kek-version
    ARTIO_KEYRING_KEK_PRIOR    older versions, as "1:9f3a…,2:c40b…"

Unwrapping uses the version the row recorded and never tries the others. Trying
each key until one worked would answer correctly today and hide two failures
worth catching — a row whose recorded version is wrong, and a rotation that
wrote the ciphertext without the version. Both read perfectly until the old key
is retired, which is exactly when nothing can be recovered.

### Approval is a merged pull request

Propose the rotation as a pull request in whatever repository your operators
review. Branch protection enforces how many reviewers, CODEOWNERS decides who
they may be, the review is recorded against a commit, and the exchange is
immutable and retained. None of that is worth rebuilding here, so the vault
checks the result instead:

- the authorization must name the rotation actually about to happen, assembled
  from this vault rather than read from the document
- the pull request must have merged
- approvals of any commit other than the one that merged do not count, which is
  what stops a reviewed request becoming an unreviewed one with a push
- the requester's own approval does not count towards the requirement

The vault is handed the authorization rather than fetching it. A vault that
asked GitHub itself would be authorised by whatever could answer as GitHub, and
would need a credential to read the repository.

### Running one

    artio-keyring rotation
    artio-keyring rotate -from 1 -authorization approved.json

`rotation` prints the keys under each version beside the versions this vault can
open. The gap between those two is the interesting part: keys under a version
with no key held mean a vault started without something it needs, and `/readyz`
refuses on it.

`rotate` loops, moving a bounded number of keys per call and printing a line per
pass. It is interruptible: every batch commits, and a row is finished when it
records the current version, so stopping and running again tomorrow loses
nothing and repeats nothing.

### Retiring the old key

Only when nothing records it. `rotation` says when that is true, and it is the
last step rather than the first — while any row still names a version, the key
for it has to be in `ARTIO_KEYRING_KEK_PRIOR`. Removing it early makes those rows
unreadable, and no later step can undo that.

## No foreign keys

None, anywhere, and this is where Artio Keyring follows Artio Custody rather than ordinary
application-schema habit. Postgres runs a foreign key as a per-row
after-trigger — each inserted row its own `SELECT ... FOR KEY SHARE` against
the parent. Measured on 8192 rows against a twelve-million-row parent:

| | per row |
|---|---|
| FK trigger | 97 µs |
| the same lookups, set-based in one statement | 5.9 µs |

13× the wall clock for 31% more WAL. The constraint reads as declarative and
executes as a cursor, which is what makes it easy to put on a hot path without
noticing. Integrity comes instead from writing both sides in one transaction
and joining through `subject` on every read, so an orphan is unreachable rather
than merely invalid.

## Layout

| | |
|---|---|
| `core/subjectkey` | the KEK sets, and wrapping keys under them |
| `core/envelope` | the `enc:<key id>:<…>` value format |
| `core/shardidx` | the resolve index as a mapped file: identifiers and fixed-width wrapped-key records |
| `core/rotation` | whether an approved pull request permits a rotation |
| `core/hygiene` | the memory protections a process holding keys applies |
| `core/pgschema` | the schema, embedded so it cannot drift from the binary |
| `keyvault/pgstore` | the store, the replication gate, and the rotation |
| `keyvault/api` | the wire surface |
| `keyvault/cmd/artio-keyringd` | the daemon |
| `client` | a separate module, so a pipeline does not link the database driver |
| `custodian` | the operator's CLI |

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

## Checks

```bash
ci/check.sh
```

gofmt, vet, build and `go test -race` over every module in the repository,
plus what the repository has beyond Go. It prints, on success, the list of
things it does not cover — the live databases, the cloud accounts, the
fuzzers beyond their seed corpus. A gate that quietly covers less than the
reader assumes is how a guarantee turns back into a habit.

### What CI runs

Every push and pull request (`.github/workflows/ci.yml`): `ci/check.sh`
twice, once against a PostgreSQL 17 service and once against PostgreSQL 18,
with `ARTIO_KEYRING_TEST_DSN` set, so the `keyvault/pgstore` and
`keyvault/api` store tests run rather than skip.

Not run in CI: the load rig and the build-rate measurement
(`ARTIO_KEYRING_LOAD`, `ARTIO_KEYRING_BENCH_ROWS`; measurements, not checks),
and the HSM and cloud KMS backends, which need credentials CI does not have.
