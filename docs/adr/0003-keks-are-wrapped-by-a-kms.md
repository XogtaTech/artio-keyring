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

**The KEK is stored only as ciphertext that a key inside the KMS is needed to
open, and is opened into the daemon's locked memory at start.** The wrapped KEKs of a
vault are a key set, one directory with the KMS's name, its keys, the vault's identity
for it and a file for each KEK. `-kek-set` names it; without it the KEKs are hex files,
as they were. [ADR 0004](0004-a-vault-moves-between-kmss-with-approval.md) is about how
a set changes. A file holds one line:

```
artio-wrapped-key-v2.<kind>.<version>.<vault id>.<approver>.<place>.<previous approver>.<move>.<sealed KEK>.<sealed data key>
```

The KMS makes a 32-byte data key. The KEK is sealed here under that data key,
with AES-256-GCM, and the data key is stored beside it as only the KMS can open
it. The KMS never sees a KEK.

Rows, KEK versions, rotation and the read-only refusal are untouched, because
only where a KEK is read from has changed.

### Fetching is one side, using is the other

This is a rule and not a description:

- **Fetching** is a provider, one small package for each KMS
  (`kms/vaulttransit`, `kms/rangerkms`, `kms/awskms`, `kms/gcpkms`, `kms/azurekv`). It authenticates, and it creates or opens
  one data key under a named key. It knows nothing of KEKs, vaults, kinds,
  versions, rows or files.
- **Using** is written once (`kms/wrapped`, and the daemon): the stored form,
  the seal and its binding, the refusals, retries and their bound, the row
  check, the audit line, rotation, start-up, zeroing. It never asks which
  provider it has.
- `kms/open` turns a name into a provider and is the only place that knows the
  names. `kms/boundary_test.go` fails when a provider imports the using side,
  or anything else imports or names a provider.

A new KMS is then a new provider that passes one conformance suite
(`kms/kmstest`: round trip, wrong key, wrong context, a denied identity, an old
key version after a roll-over, a server that is unreachable, slow, throttling,
oversized or malformed, one that repeats the request back, a certificate that
does not verify, a redirect) and one start of a vault. Nothing that has been
reviewed changes.

The packages are a module of their own, `artio-keyring/kms`, for Artio Custody
to use as well. It depends on `artio-secrets` for the estate's link and proxy
rules, which `keyvault` already had through `artio-obs`, and on `gokrb5` for
Kerberos, which Artio DR and artio-etl already use: pure Go, no cgo. It is tagged with a
release, `kms/vX.Y.Z`, before `keyvault` requires it, as `core` is.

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
shares and which the daemon reads from the database), the kind and the version.
The binding is the associated data of our own seal, so it holds in the same way
with every KMS, one that authenticates nothing included. The same text is
passed to the KMS where it takes additional data (`associated_data` in Transit,
the encryption context entry `artio-context` in AWS, which CloudTrail logs).
That is a second lock, and no argument here rests on it.

The KMS key's name is in the set's `set.json`, and its address and CA in the settings of
the identity. A digest of all three is part of the seal, so a KEK does not open through
settings that name another place, which is not asked either.

This says a file is intact and what it was wrapped as, not that it holds the
right KEK. So the daemon also tries each KEK on up to five rows recorded under
its version, and refuses to start if it opens none, or if a row is recorded
under a version above the current one: the newer KEK is then missing, and new
subjects would go back under the one it superseded. It does so under every
custody. A KEK that opens some of its rows and not others is a warning.

Neither check is enough to destroy a hex file on. They say what the daemon held
when it started, and the file may have changed since. `-match-hex-keks` proves
it at the moment it is asked: it opens every KEK in the set, through the KMS and
with the vault's identity, and compares each with its hex file in memory. A version that is missing, extra or different is a refusal,
and so is one whose sampled rows did not all open.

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
| While running, the KMS is down | Nothing. Every operation goes on, for however long; the KMS is not called again |
| The database fails over during an outage | The primary's daemon moves to the promoted database on `SIGHUP`, with the KEKs it holds. A read-only daemon goes on resolving |
| `SIGHUP` reaches a daemon that is still starting | It is kept, and acted on once the vault serves |
| A subject is erased or linked while the index is loaded again after a move | The change holds: it is applied to the index being loaded as well. The listener moves to the new database before the load begins, so what other vault processes change is heard |
| A restart during an outage | It waits for the KMS and starts by itself when the KMS is back. Until then that daemon serves nothing, so do not restart one to follow a failover |
| The KMS key is disabled | Running daemons keep their KEK; the next start fails. To cut access now, stop the daemons too |
| The KMS key is deleted or lost | No KEK opens again, and once the last daemon stops neither does any subject's data |

**Open: the primary's host is lost during a KMS outage.** What is left is the
read-only daemon at the other site. After its database is promoted it goes on
resolving and refuses the rest with a 403, because it was started read-only and
has no restricted KEK. To become the primary it has to be restarted with the
primary's settings, which waits for the KMS. So new subjects and erasures wait
too. Three ways to answer that:

1. *As it is.* Reads survive, writes wait for the KMS.
2. *The read-only daemon takes the primary's role on an operator's `SIGHUP`, once
   its database is promoted, without the restricted KEK.* Its operational KEK is
   all that resolving, minting, erasing, linking and purging need. A load that
   names a retention class and an investigation are refused with a 503 that says
   why, until the daemon is restarted with the primary's settings. An erasure
   cannot skip a retained copy: the copy is made when the class is named, before
   the data is encrypted, so a refused load leaves nothing to retain.
3. *The other site holds the restricted KEK wrapped, and an identity that may
   open it, used only after a promotion.* It heals by itself, and the read-only
   site can then always open the restricted KEK, which is what it must not.

The second is recommended. It changes what a read-only vault may become, so it
is the owner's decision and is not built.

Offline escrow of a KEK in the clear would cover the last row and reopen the
gap this closes. It is the estate's decision; the product does not make copies.

### The KMS key's own rotation

The KMS keeps the old versions of a rolled-over key, so wrapped KEKs still open
and nothing has to be done. `key-set rewrap` opens every KEK with the vault's identity
and has the custodian's wrap it again under the key's current version, for when an old
one is to be retired (Transit's `min_decryption_version`). It is the same KEK, so no
row changes.

### Providers

| | Now | Why |
|---|---|---|
| HashiCorp Vault Transit | Yes | On-premises estates already run Vault for Artio. The data key is made here and encrypted by Transit: its own data-key endpoint takes no associated data, and this way a custodian's identity needs only `encrypt`. Tested against a real Vault |
| Ranger KMS | Yes | The key server a Cloudera estate already has. [Below](#ranger-kms). Tested against a real one, 2.9.0, with Kerberos and Ranger's policies |
| AWS KMS | Yes | `GenerateDataKey` and `Decrypt`. Tested against an emulator and against a server written from AWS's documentation; the request signature against AWS's published example. **Not run against AWS itself** |
| Google Cloud KMS | Yes | The data key is made here and encrypted there. Tested against a server written from Google's documentation. **Not run against Google Cloud itself** |
| Azure Key Vault, Managed HSM | Yes | The data key is made here and wrapped there, with one pinned algorithm for each kind of key. Tested against a server written from Microsoft's documentation. **Not run against Azure itself** |

None of the three clouds is claimed until `make live-kms` has passed against the
real service ([docs/cloud-kms.md](../cloud-kms.md), which also has the identities
and the rights).

Each is plain HTTPS, with the certificate verified, TLS 1.3 (`ARTIO_TLS_MIN=1.2`
lowers it), the estate's proxy rule, and no redirect to another origin. The AWS
SDK would add about a dozen modules to a process that holds keys, for one
signature of some forty lines. What that gives up is IAM roles for service
accounts (web identity) on EKS, which is refused rather than passed over for the
node's role: use Pod Identity, or an instance or task role.

For the same reason Google Cloud KMS and Azure Key Vault are spoken to over their
REST APIs. Measured with Go 1.26.12 on a program that makes one call, stripped:
Google's client library adds 33 modules, gRPC among them, and 11.0 MB; Azure's
two add 14 modules and 3.2 MB. The two providers here add no module, and 85 kB to
the daemon. What it costs is that logging in is written here: five ways for
Google, five for Azure, each tested. The libraries' default credential chains
would also look in a home directory and in the environment by themselves, which
two KMSs in one process must not.

### Ranger KMS

It speaks the Hadoop KMS REST API, which does not encrypt what a caller sends. It
generates a data key already encrypted under a named key, and decrypts one. That
is all fetching asks for, so Ranger is an ordinary provider. The sealed data key
is the encrypted key, its IV and the name of the key version that made it.

- **It authenticates nothing.** The API takes no additional data, and the
  encryption is AES-CTR, so a data key altered in the file opens to a wrong one
  and not to an error. Our own seal is what refuses it, as it refuses one offered
  for another vault, kind or version.
- **The configured key wins.** The stored form has to name a version of the key
  the daemon was given (`<key>@<n>`), and is refused before the KMS is asked if
  it does not. The KMS checks the same thing.
- **Use a 256-bit key.** A data key is as long as the key that made it, and
  Hadoop's default is 128 bits. A shorter one is refused, saying so.
- **After a roll-over** the KMS keeps the old versions and opens what they made.
  `key-set rewrap` moves the KEKs to the new one.
- **Identity is Kerberos**, by SPNEGO inside the verified TLS link, with an
  owner-only keytab. The KMS's `simple` mode believes whatever name it is told,
  so it is refused except for a loopback address, for tests. No delegation token
  is asked for: a start makes one or two calls.
- **The keytab holds a random key, of AES types alone**: made with `ktadd` or
  `-randkey`, never from a password, and with no RC4. `KRB5_CONFIG` names the KDC and is
  not part of the place an approver signs for, because the KMS itself is held by its
  address and its CA. A false KDC, or a false `krb5.conf`, cannot open a key. What it gets
  is a login message to guess at offline, in the weakest type the keytab has: hopeless
  against a random AES key, and not against a password.
- **TLS alone proves the server.** Kerberos shows the KMS who is asking. Its
  mutual half, which would show the caller that the KMS is the `HTTP/<host>` of
  the realm, is not checked. So the certificate and the CA in
  `RANGER_KMS_CACERT` are the whole proof: give it the CA of the KMS and not a
  wider bundle.
- **TLS.** Ranger KMS offers TLS 1.2 alone unless
  `ranger.service.https.attrib.ssl.enabled.protocols` says otherwise. Enable
  1.3 there, or accept 1.2 with `ARTIO_TLS_MIN=1.2`.

| Ranger policy on | Custodian | Primary | Read-only vault |
|---|---|---|---|
| the operational key | Generate EEK, Decrypt EEK | Decrypt EEK | Decrypt EEK |
| the restricted key | Generate EEK, Decrypt EEK | Decrypt EEK | none |

A custodian needs Decrypt EEK as well, because generating returns only the
encrypted key. So here a custodian can also open what they wrap, which they
cannot in Vault. Nobody else needs these keys: in particular not the
administrators that Ranger's default policy for all keys names.

**What Ranger KMS keeps its own keys under decides what this is worth.** By
default its master key is a row in its database (`ranger_masterkey`), under a
password kept on the KMS host, by `PBEWithMD5AndDES` as 2.9.0 installs it. That is
a weak lock. Treat a copy of that database as a copy of the keys: with it, a
wrapped KEK and a copy of our table, everything opens offline again. It is still
two systems and two sets of administrators rather than one file. With the master
key in an HSM (Luna, KeySecure) or a cloud's key service, a copy of the database
opens nothing; the keys themselves are still used in the KMS's memory. For card
data, ask for that.

### Reaching an HSM

There is no PKCS#11 in the daemon, and this does not claim an HSM on its own.
The key is in hardware when the KMS keeps it there:

- AWS KMS keeps its keys in HSMs, and its external key store (XKS) uses a key
  held in the customer's own HSM or key manager, outside AWS.
- Ranger KMS can keep its master key in a Luna or KeySecure HSM. The keys under
  it are used in the KMS's memory.
- Vault Enterprise can seal itself with an HSM over PKCS#11, which protects
  Transit's keys where they are stored; in use they are in Vault's memory. Its
  managed keys delegate to an HSM. That key type has not been tested here.

### Identities

| Identity | Operational key | Restricted key |
|---|---|---|
| Custodians | create | create |
| The primary | open | open |
| A read-only vault | open | none |

The approver has a third key, which none of these may use.

To create is `encrypt` in Transit and `kms:GenerateDataKey` in AWS; to open is
`decrypt` and `kms:Decrypt`. [Ranger](#ranger-kms) differs.

`key-set` is a command of `artio-keyringd`, so that there is one program to install. The
KMS enforces the table; the daemon cannot see its own policy.

The daemon needs the KMS for a second at start, so it revokes the token of an
AppRole or Kubernetes login as soon as the KEKs are open, or could not be. This
is best effort and logged when it fails: the token's own lifetime is the limit
then. A token the operator supplied is theirs and is left alone.

In Google Cloud KMS the two rights are `useToEncrypt` and `useToDecrypt`, and in
Azure `wrap` and `unwrap`. With an RSA key in Azure, whoever may read the key has
its public half and needs no right to wrap: see
[docs/cloud-kms.md](../cloud-kms.md#azure-key-vault-and-managed-hsm).

## Moving an existing vault

1. Create the two KMS keys and the identities. A Transit key keeps Vault's
   defaults: `exportable` or `allow_plaintext_backup` would let it leave Vault,
   which undoes this decision and cannot be reversed for that key, and
   `deletion_allowed` would let one call lose the vault. `key-set` warns about
   them when the custodian's identity may read the key. AWS KMS has no such export.
2. The approver makes their key (`key-set approver-new`).
3. `key-set init` wraps every KEK in use, prior ones included, at the version it has now,
   and opens each again with the vault's identity.
4. Start the daemon with `-kek-set` and without the variables of the hex files. The log
   has a `kek check` line for each kind and version. Give each read-only
   vault a set of its own, without the restricted KEK and with its own identity.
5. Copy the active set somewhere else as well. Without it the KMS opens nothing, and once
   the hex is gone it is the only form of the KEKs.
6. Run `artio-keyringd -match-hex-keks` with `-kek-set` and the hex files' variables. When
   it exits 0, destroy the hex files and every copy of them, at once: it speaks for the
   moment it ran.

No row is rewritten. Before step 6, going back is the old files and no flags.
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
vault_id = …` puts it back). In a set each kind has its
own versions: a rotation adds to one or both, and an old restricted KEK stays for as
long as a retained copy is under it.
