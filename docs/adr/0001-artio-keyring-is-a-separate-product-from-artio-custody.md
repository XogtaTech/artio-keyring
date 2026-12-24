# ADR 0001 — Artio Keyring is a separate product from Artio Custody

**Status:** accepted
**Date:** 2026-08-30

## Context

Artio Custody tokenises cardholder data. A token-to-PAN mapping there must never be
lost: a PAN whose mapping is gone cannot be recovered by backfill, because the
mapping never existed anywhere else. Artio Custody's whole design follows from that —
synchronous replication gating assignment, a global uniqueness constraint on
the token, online DEK rotation with both versions live.

Erasure asks for the opposite. A subject's key must be destroyable on request
and must stay destroyed, because that destruction is what an erasure
attestation asserts. There is no backfill, and that is the feature.

The first attempt put both in one service. It produced two defects within a day
of each other, and both were failures of a codebase trying to hold two
contradictory rules at once.

## Decision

**Two products.** Artio Custody keeps PCI tokenisation. Artio Keyring holds per-subject data
encryption keys and destroys them. Different repositories, different schemas,
different operational lifecycles, and — because the network zones differ —
different deployments. PII may need exposure to a cloud that cardholder data
must not reach.

Artio Keyring is source-available under the Business Source License 1.1, each
version converting to Apache 2.0 four years after its first public release (see
LICENSE; this ADR originally said Apache 2.0, which was never the licence it
shipped under). The claim it makes is that a key is gone; that claim is worth
more when the implementation can be read.

### 1. The subject identifier

A subject is `<type>:<identifier>` — `mainframe:400`, `patient:1234`. The
namespace is not decoration: without it, patient 7 and customer 7 share one key,
and erasing either reports having erased both.

**A subject identifier is never reused.** Not after the person leaves, not after
the account closes, not after the retention period expires. Reissuing an
identifier grafts a new person onto an old erasure record — either their data is
unreadable for reasons nobody can explain, or an erasure that was attested to
did not cover what it said it covered. This is unconditional and does not depend
on whether the key survived.

### 2. Identity resolution happens late, and that is normal

The precondition is not that MDM resolves identity *before* ingestion. It is
that MDM resolves it *eventually*. Source systems mint their own identifiers;
the mainframe's customer 400 and the claims system's patient 1234 have no reason
to match, and the resolution arrives after both loads have landed.

So a link does not re-encrypt anything. Existing ciphertext stays under the key
that wrote it; new data mints under the master's key; and an erasure destroys
every key in the group. Re-keying would mean rewriting every file the ciphertext
reached, which for a warehouse is not an operation anyone will authorise.

The cost is stated in §3.

### 3. Which mode a column gets is decided by what it is, then by how it is used

Not by how sensitive it looks.

**The default is cardinality.** An attribute that identifies an individual —
name, email, address line, account number, date of birth — is a Artio Keyring column:
it is read back for that person and erased with them. An attribute shared by
many people — city, state, country, product code, diagnosis category — is a
pseudonymize column: it is what analytics groups by, so it needs one key and
must stay deterministic across the whole population.

That test is answerable by looking at the column. "How will this be used?"
requires knowing consumers who may not exist yet.

**Then the exceptions, which are few and all of one shape:** an attribute that
identifies an individual but is *also* a legitimate grouping key across people.
Telephone number is the canonical case — individual-level PII by any reading,
and the thing fraud analytics groups by to find one number across many
accounts. Postcode is another, depending on granularity: a full UK postcode
covers about fifteen households and is near-individual; the district is
categorical.

Where the two tests disagree, the answer is usually **`fpe`** rather than
either. It is better than `pseudonymize` for these columns on three counts: the
value still looks like a phone number so downstream validators pass, it is
deterministic under one key so grouping across people works, and it is
reversible — a fraud analyst who needs to actually dial the number can.
`pseudonymize` is a one-way MAC and gives up the third.

Two things follow from that, and both need saying out loud.

**FPE preserves format, not meaning.** An enciphered postcode looks like a
postcode and is not one. Co-membership survives — everyone who shared a
postcode still shares one — so "how many customers live at the same address"
is answerable. "How many customers in London" is not, and will not error; it
will return a confident number about a place that does not exist. Where
geography is the point, generalise instead: truncate to the district and leave
it in the clear, which is disclosure control rather than encryption.

**An FPE column is not erasable per person.** One key covers the column, so
destroying it destroys everyone's. The per-person erasure guarantee reaches
`encrypt` columns and no others. That is a real limit on what an attestation
covers: erasing a customer destroys the key to their name, address and email,
and leaves an enciphered phone number behind that is reversible under a column
key someone still holds.

So a contract that claims erasability has to put the identifying attributes in
Artio Keyring, and treat whatever remains under `fpe` or `pseudonymize` as data that
must be non-identifying once separated from the identity — or be deleted with
the row. Whichever it is, it is a decision to make when the contract is
authored, not one to discover when the first deletion request arrives.

| If the column is | use | because |
|---|---|---|
| grouped, joined or counted **across people** | `pseudonymize` | one key, deterministic everywhere |
| read back by an authorised consumer, and erasable per person | `encrypt` | the key is the subject's |
| a PAN that must leave scope | `vault-token` (Artio Custody) | irreversible |
| needed in original shape by a downstream validator | `fpe` | length and check digit survive |

**Never aggregate on an enciphered column.** `encrypt` with `determinism:
subject` is deterministic *within one subject's key*, deliberately, so that
equality does not leak between people. The moment identity resolution gives one
person a second key — which §2 says is the normal case — the same value
encrypts differently under each, and a `GROUP BY` splits one person into two
rows.

The fix is not to decrypt for analytics. It is to group by the identifier, which
is in the clear, canonicalised through the identity graph.

**When in doubt, pseudonymize.** If a column will be aggregated and there is any
uncertainty about whether identity resolution guarantees one key per person for
ever, that settles it — because of the shape of the two mistakes, not their
likelihood:

- Choosing `pseudonymize` wrongly is **loud**: someone asks to read the value
  back or erase it per person, cannot, and says so on the first attempt.
- Choosing `encrypt` wrongly is **silent**: aggregations return inflated counts
  and split groups, every query succeeds, and the discrepancy surfaces — if it
  surfaces — after someone has acted on the numbers.

Given the same uncertainty, prefer the failure you will notice.

### 4. Two KEKs

The operational KEK wraps the keys the estate uses nightly. It is destroyed for
a subject when that subject is erased.

The restricted KEK wraps a copy retained past the erasure where a retention
obligation requires it — an AML investigation window outlives a deletion
request, and the two obligations have to coexist without either being quietly
dropped. Reaching it is an investigation with a named authority, not a query.

Separate keys, separate custodians. An operational compromise does not reach the
retained copies, and the restricted custodians cannot read the estate. The KEK
label is bound into every wrap as additional authenticated data, so this is
enforced by the cryptography and not by which connection string was used.

Both KEKs are supplied to the process: from owner-only files named by
`ARTIO_KEYRING_KEK_FILE` and `ARTIO_KEYRING_KEK_RESTRICTED_FILE`, or, only
under the `-allow-env-secrets` opt-in, from the variables themselves (amended
2026-12-12; this ADR first said "from the environment"; amended again when the
file form became the default). A read-only vault, serving a standby,
is supplied the operational KEK only, and refuses to start with the restricted
one (amended 2026-12-13). A KEK generated at boot makes every key
written by the previous process unreadable, which is not a design — it is an
outage that looks like an erasure.

### 5. Replication: `on` is the floor, not `remote_write`

Minting is gated on synchronous replication. Resolving is not: keys that already
exist release nothing new, so a batch of known subjects proceeds during a
standby outage while new subjects are refused with a retryable 503.

Destruction is gated too (amended 2026-12-23; this ADR first gated minting
only), and so is every other write a failover must not lose: erasures, purges,
rotation batches, identity links, retention holds and investigation records are
refused with the same 503 unless their commit will wait for a synchronous
standby. An erasure lost to a failover is a destroyed key that comes back after
its attestation was issued. A load of known subjects that names a retention
class therefore stops too.

Artio Custody's `Enforcing()` accepts `remote_write`. Artio Keyring does not. `remote_write`
guarantees only that the standby's operating system has the WAL in its buffers;
a standby OS crash loses it. The 50M measurement report reached the same
conclusion for the token path and recorded it as an open finding. A key is worse
than a token here: a DEK that does not survive a failover takes every row
encrypted under it, unreadable, and not recoverable by backfill.

## What the first implementation got wrong

Three defects, all found by running the thing rather than reading it. Each is
now a schema constraint, a trigger, or a test — because each was a case of code
being asked to remember something.

### 5a. A tombstone written on the members and checked on the canonical

Shredding marked every identifier that *held a key*. The mint path asked whether
the identifier's **canonical** was marked. An MDM master usually holds no key of
its own — it comes into existence when the first link names it — so it was never
marked, and every identifier in the group stayed mintable after the person had
been erased. The evidence file said erased; the next nightly load minted a fresh
key and encrypted new data under it.

Now: erasure state is written on every identifier in the group and on the
canonical, the mint path refuses on either, and
`subject_erased_holds_no_key` plus `subject_no_resurrection_trg` make the
database refuse even if the service is wrong.

The constraint deliberately does **not** assert the converse. A live subject may
hold no key: an alias that mints under its master, and an unminted master, both
do. Asserting it would have forbidden exactly the shape the bug hid behind.

**General form:** where an identity graph collapses many identifiers to one, a
fact recorded per-identifier and read per-identity will disagree with itself
exactly when the graph is doing its job.

### 5b. A read that was a write

`status` answered "is this person in the estate?" by requesting a key, because a
key request distinguishes live from erased without a dedicated call. That
endpoint mints on a miss. Asking about someone who had never appeared in a load
**created** them and then reported them live — a true statement whose only cause
was the question. An auditor sampling identifiers would have populated the vault
with their sample.

Now: `GET /v1/subject` is read-only, and `unknown` is a distinct state, because
*no key has ever been issued* is a different fact from *live*.

**General form:** a lazily-creating read is a reasonable cache primitive and an
unreasonable basis for a compliance answer.

### 5c. A minted key silently discarded

The mint used `INSERT … ON CONFLICT DO NOTHING`. A linked identity already has a
row — the master, holding no key — so the insert did nothing, the minted key was
thrown away, and the next batch minted another. Rows written under the first key
could not be read with the second, and both batches reported success.

Now: the conflict clause is an update that `COALESCE`s, so whoever committed a
key keeps it and a concurrent loser adopts it rather than overwriting, and the
`RETURNING` value is authoritative rather than the one the caller generated.

This one was found by asking whether a key survived a restart. It did not, and
the reason had nothing to do with restarts.

**General form:** an upsert whose conflict branch does nothing is a silent
discard, and the value discarded is the one the caller is about to rely on.

### 6. Encryption and decryption are different deployments

Both vaults stay on-premise. Encryption mints — a write, at the primary, gated
on synchronous replication. Decryption resolves — a read, which is what a
standby is for. A cloud region therefore gets a read-only vault on a second
standby, able to resolve existing keys and refusing to mint, erase, link or
purge. The role is detected from the database rather than configured.

`LISTEN`/`NOTIFY` does not cross streaming replication, so such a vault learns
about erasures only from the periodic sweep. This is precisely what §5's stated
propagation bound buys: measured WAL lag of 5–29 ms, a sweep every hour, inside
a 24-hour commitment, inside a 30-day statutory window. Had the design claimed
immediate propagation, the cloud deployment would have been impossible to
justify; against a bound it is arithmetic.

## Consequences

- Two repositories to run, two schemas to migrate, two sets of KEK custodians.
- A pipeline needs both when a table has PANs *and* erasable PII. They are
  separate endpoints in separate zones, which is the point rather than an
  inconvenience.
- Artio Keyring being source-available means the erasure logic is auditable, and that the
  benchmark and walkthrough in the article are reproducible by a reader.
- Artio Custody's `remote_write` finding remains open in Artio Custody. Artio Keyring diverging
  does not fix it there.
