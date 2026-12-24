# 3. KEKs are wrapped by a KMS and opened at start

Proposed, 2026-12-24. Needs the owner's security review before merge.

## Context

A KEK is hex in an owner-only file. Whoever holds the operational KEK file and
a copy of the `subject` table (a backup, a standby, the mapped index file) can
decrypt every live subject offline, and nothing records it. File permissions
and separate custodians are all that stand in the way. A bank asks for the key
to be in a KMS or an HSM.

What the design has to fit:

- A load opens millions of subject keys. A KMS call takes milliseconds and is
  rate limited, so there cannot be one per key.
- A read-only vault on a standby must not get the restricted KEK.
- A KEK rotation is online, by version, and approved by a merged pull request.
- The daemon is one static Go binary, built without cgo.

## Decision

**The KEK is stored only as ciphertext, wrapped by a key that never leaves the
KMS, and opened into the daemon's locked memory at start.** `-kek-custody`
chooses the KMS; the default, `file`, is what there was. The KEK files keep
their names and rules and hold a wrapped KEK instead of hex:

```
artio-wrapped-kek-v1.<kind>.<version>.<vault id>.<KMS ciphertext>
```

Rows, KEK versions, rotation and the read-only refusal are untouched, because
only how a KEK file is read has changed.

### Alternatives

- **The KMS wraps each subject key.** The KEK would never be in our memory. It
  costs a network call per key, or per cached key, and the subject keys would
  be in our memory all the same: root on the host would read those instead.
  Rejected on throughput.
- **A layer between: many intermediate keys, opened on demand.** It bounds what
  one read of memory yields, but a bulk load touches all of them. Not worth a
  schema change now, and nothing here prevents it later.
- **PKCS#11.** It needs cgo and a vendor library in the process. Rejected; see
  below.

### Binding

A wrapped KEK is bound to the vault (`vault_state.vault_id`, which a standby
shares and which the daemon reads from the database), the kind and the version:

1. As the KMS's additional authenticated data: `associated_data` for Transit,
   the encryption context for AWS (`artio-keyring-vault`, `artio-kek-kind`,
   `artio-kek-version`), which CloudTrail logs and a key policy can condition
   on. The KMS refuses a ciphertext offered as anything else.
2. Inside the plaintext, in front of the KEK, because a KMS that does not know
   the parameter would ignore it. It also means that something else encrypted
   with the same KMS key is not taken for a KEK.

The KMS key's name comes from the daemon's flags and not from the wrapped file.
Otherwise whoever could replace the file could name a KMS key of their own.

A KMS says a ciphertext is intact, not that it holds the right KEK. So the
daemon also tries each KEK on up to five rows recorded under its version, and
refuses to start if it opens none. This is what makes it safe to destroy the
hex file after a move. It runs under `-kek-custody` only, so a file-custody
vault starts exactly as it did.

What it costs a start does not depend on the size of the vault. Operational
rows are read in the order of the index a rotation already uses
(`subject_rotation_idx`), so no index is added. Each version has two seconds. A
version not sampled by then is logged as `NOT CHECKED`, by kind and version, and
the daemon starts: it is a check of what the operator did, and not worth an
outage. Two cases can run out of time on a large vault: a version just drained
by a rotation, until the table is vacuumed, and a version with few or no
retained copies, which have no index by version. An index for the second would
cost every retention hold a write for the sake of a start.

The resolve index also holds a version for each key, but it is loaded after the
KEKs and has the same rows to go through.

Milliseconds on 5 million subjects and 5 million retained copies, PostgreSQL 17
in a container on a laptop, planner statistics from before the rotation, cold
cache then warm. "Equality" is the plain `dek_version = $1 LIMIT 5`:

| | Equality | As built |
|---|---|---|
| Operational, 3 rows left at the end of the table | 1,064 / 437 (whole table) | 0.32 / 0.06 (4 blocks) |
| Operational, common | 0.24 / 0.05 | 0.23 / 0.03 |
| Operational, absent | 0.19 / 0.06 | 0.42 / 0.03 |
| Operational, absent, generic plan | 1,327 / 404 (whole table) | 0.14 / 0.03 |
| Operational, 3 rows left, not yet vacuumed | 1,529 / 803 | 1,900 / 123 |
| Restricted, common | | 1.6 / 0.1 |
| Restricted, absent | | 754 / 115 (whole table) |

### Failure

| When | What happens |
|---|---|
| At start, the KMS does not answer: a transport error, a throttle or a 5xx | The request is tried up to three times more, after 1, 2 and 4 seconds, with 15 seconds for a try and **45 seconds for the whole start**. Then the daemon logs why and exits, and the supervisor restarts it |
| At start, the KMS refuses, its certificate does not verify, or the KEK is for something else | The daemon logs why and exits at once. There is never a fallback to a file |
| While running, the KMS is down | Nothing. Subjects are minted, read and erased as before; the KMS is not called again |
| A restart, or a failover that starts a daemon, during an outage | It waits for the KMS. **A KMS outage and a restart together are an outage of the vault**, so the KMS has to be as available as the vault, in each site |
| The KMS key is disabled | Running daemons keep their KEK; the next start fails. To cut access now, stop the daemons too |
| The KMS key is deleted or lost | No KEK opens again, and once the last daemon stops neither does any subject's data |

Offline escrow of a KEK in the clear would cover the last row and reopen the
gap this closes. It is the estate's decision; the product does not make copies.

### The KMS key's own rotation

Vault and AWS keep old versions of a rotated key, so wrapped KEKs still open
and nothing has to be done. Before raising Transit's `min_decryption_version`
past the version a wrapped KEK used (it is in the ciphertext, `vault:v1:`),
rotate the KEK, so that none in use is under it.

### Backends

| | Now | Why |
|---|---|---|
| HashiCorp Vault Transit | Yes | On-premises estates already run Vault for Artio. Tested against a real Vault |
| AWS KMS | Yes | Two JSON operations. Tested against an emulator; the request signature against AWS's published example. **Not run against AWS itself** |
| GCP Cloud KMS | No | It fits the interface: encrypt and decrypt take additional authenticated data. There was no project to test against, so it is not claimed |
| Azure Key Vault | No | Wrapping with an RSA key takes no additional authenticated data, so only the binding inside the plaintext would hold. To be decided with a tenant to test against |

Both are plain HTTPS, with the certificate verified, TLS 1.3 (`ARTIO_TLS_MIN=1.2`
lowers it), the estate's proxy rule, and no redirect to another origin. The AWS
SDK would add about a dozen modules to a process that holds keys, for one
signature of some forty lines. What that gives up is IAM roles for service
accounts (web identity) on EKS: use Pod Identity, or an instance or task role.
The link and proxy rules come from `artio-secrets`, which was already in this
module's graph through `artio-obs`; there is no new module.

### Reaching an HSM

There is no PKCS#11 in the daemon, and this does not claim an HSM on its own.
The key is in hardware when the KMS keeps it there:

- AWS KMS keeps its keys in HSMs, and its external key store (XKS) uses a key
  held in the customer's own HSM or key manager, outside AWS.
- Vault Enterprise can seal itself with an HSM over PKCS#11, which protects
  Transit's keys where they are stored; in use they are in Vault's memory. Its
  managed keys delegate to an HSM. That key type has not been tested here, and
  Artio needs one that accepts `associated_data`.

### Identities

| Identity | Operational key | Restricted key |
|---|---|---|
| Custodians, who run `-wrap-kek` | encrypt | encrypt, by the restricted custodians |
| The primary | decrypt | decrypt |
| A read-only vault | decrypt | none |

`-wrap-kek` is a mode of `artio-keyringd`, as `-migrate` and `-build-index` are,
so there is one implementation, and it uses no database. The KMS enforces the
table; the daemon cannot see its own policy.

The daemon needs the KMS for a second at start, so it revokes the token of an
AppRole or Kubernetes login as soon as the KEKs are open, or could not be. This
is best effort and logged when it fails: the token's own lifetime is the limit
then. A token the operator supplied is theirs and is left alone.

## Moving an existing vault

1. Create the two KMS keys and the identities. A Transit key keeps Vault's
   defaults: `exportable` or `allow_plaintext_backup` would let it leave Vault,
   which undoes this decision and cannot be reversed for that key, and
   `deletion_allowed` would let one call lose the vault. `-wrap-kek` warns about
   them when its identity may read the key. AWS KMS has no such export.
2. Wrap every KEK in use, prior ones included, at the version it has now.
3. Point the KEK files at the wrapped forms, add the flags and restart. A
   prior list is `version:<wrapped>`. The log has a `kek check` line for each
   kind and version.
4. Do the same for each read-only vault, with its own identity.
5. When no `kek check` line says `NOT CHECKED`, destroy the hex files and every
   copy of them. If one does, vacuum the tables and restart, or keep that
   KEK's hex file until a start has checked it.

No row is rewritten. Before step 5, going back is the old files and no flags.
If a copy of the hex may be out of reach, rotate the KEK afterwards.

## What it does not do

It does not protect a running host: the KEK is in the daemon's memory, and root
there can read it. It does not stop whoever holds both the wrapped file and an
identity the KMS accepts; it makes them ask, on the record, while the KMS can
still refuse. The [threat model](../THREAT-MODEL.md#keks-in-a-kms) has the
table.

## Consequences

The KMS is now needed to start, and losing its key loses the vault. A vault id
matters more: a database rebuilt by a logical restore must keep the
`vault_state` row, or no wrapped KEK opens for it (`UPDATE vault_state SET
vault_id = …` puts it back). Both KEKs take `-kek-version`, so under a KMS a
rotation wraps a new restricted KEK as well and keeps the old one as a prior
for as long as a retained copy is under it.
