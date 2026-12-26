# 2. Erasure outlives a restore, and a prior KEK is what decides for how long

Accepted, 2026-09-08.

## Context

Erasing a subject sets `dek_ct = NULL` on its row. Artio Keyring reasons carefully
about what that means across a replicated pair: a standby is read-only and
refuses to erase, `shredded_at` replicates like any other column so the
periodic sweep sees erasures even though LISTEN/NOTIFY does not cross
streaming replication, and there is a propagation SLA the sweep alone meets.

None of that says what happens when the database is restored. An erasure is a
Postgres UPDATE; a restore old enough puts the row back. Meanwhile the lake
still holds the ciphertext, in three clouds, and Artio replicates it outward
without ever holding a key.

Two things make the exposure smaller than it first appears.

The stored DEK is not the DEK. It is the DEK sealed under a KEK that lives
outside Postgres — `ARTIO_KEYRING_KEK`, with `ARTIO_KEYRING_KEK_RESTRICTED` for copies
retained past an erasure under a legal obligation, different custodians and a
different blast radius. A restored row is ciphertext, and it opens only if the
KEK that sealed it can still be loaded.

And Artio Keyring has no backups. The estate runs a primary and a streaming standby;
a standby follows an erasure rather than preserving the state before it. There
is currently nothing to restore *from*, which makes today's exposure zero by
absence rather than by design. Artio Orchestra's database is the one with backups —
`pg_dump` nightly, `postgres.backup.retentionDays: 14` — and it holds no keys.

So the lever is not database retention. It is how long a prior KEK stays
loadable, and nothing was saying. `ARTIO_KEYRING_KEK_PRIOR` is an environment
variable maintained by hand; versions were added to it during a rotation and
never removed, because nothing said when they could be.

## Decision

A prior KEK version is retired once nothing live is sealed under it, and the
window between those two moments is stated rather than left open.

`Store.RetirableKEKVersions` reports the versions a vault holds that cover no
live rows. The current version is never among them however empty the vault is
— an estate with no subjects yet has nothing under any version, and reporting
the key it is sealing new subjects with would have an operator drop it. A
version still covering rows is not among them either: a rotation in flight
needs its predecessor, which is the whole purpose of `ARTIO_KEYRING_KEK_PRIOR`.

The vault reports them on its readiness endpoint as `retirable_kek_versions`.
Not as a fault — it serves perfectly well with them — but visibly, because
each one is time in which an erasure could be undone by restoring a database
from before the rotation that emptied it.

The operational commitment: a retirable version is removed from
`ARTIO_KEYRING_KEK_PRIOR` within **thirty days**. An erasure therefore survives any
restore older than thirty days past the rotation that followed it, because the
ciphertext that comes back has no loadable key.

## Since: the restricted KEK is not the operational one

All of this is about the **operational** KEK. Copies retained past an erasure are under the
restricted KEK, and the statement that "nothing records version N any more" was made of the
operational one alone, without saying so. Whoever then destroyed both KEKs by that number lost
every retained copy. So:

- What can be retired is said of each kind. `retirable_kek_versions` leaves out a number under
  which there is a retained copy, and `retirable_restricted_kek_versions` is the restricted
  KEK's own.
- Retained copies have a rotation of their own (`rotate -kind restricted`), or a restricted KEK
  could not go while a hold exists. A copy keeps its class, expiry and owner.
- A key or a copy that does not open stays under its version and is counted there; it holds up
  no other.
- `rotation_event` has no column for the kind. The approval at `merge_commit` names
  `<vault>/restricted`, and the log has the kind.
- Dropping an old restricted KEK does nothing for erasure in a restored database: what a
  retained copy keeps is kept on purpose, until it is purged.

A vault that already lost such a KEK starts, says at every start what it lacks, and can move to
a KMS. The hex files stay then: `-match-hex-keks` ends with 3, for "what is here matches, and
rows need a KEK that is not here", as a KEK that is found later can be added to the hex files
and not to a key set. Open, for a later release:

- **An acknowledgement of the loss**, for example `-accept-lost restricted.1=2`: this version,
  this many rows, with an approval of its own, written into the database. It quiets the message
  about those rows and no other one, and lets the hex files go. Purging the copies is not a way
  to it: that destroys the evidence that they were kept, and they open again if the KEK is found.
- **A command that adds a KEK that was found to a key set**, proved by the rows under it before
  it is taken.

## Since: the planner's statistics

`ANALYZE` copied about a hundred whole wrapped keys of `subject` and of `retained_copy` into
`pg_statistic`, where anyone who may read those tables sees them in `pg_stats`, and an erasure
did not touch them. `-migrate` takes them out and sets the columns' target to 0, so that none
come back. This is about what a query can read; the next part is about the files.

## Since: what Postgres's files keep of an erased key

`dek_ct = NULL` writes a new version of the row. The old one, with the wrapped key, stays in the
table's file and in the write-ahead log, on both sides. A copy of the files has it:
`pg_basebackup`, a snapshot or an image. `pg_dump` has not, as it reads rows.

**A plain `VACUUM` does not take it out.** It frees the space in the page and does not overwrite
it. Measured on PostgreSQL 17.12 with 100 erased keys, 75 to 95 were still complete in the
table's file after it. `VACUUM FULL` writes the table anew and locks it for as long as that takes;
while an older snapshot is open it copies erased keys as well. The log had all 100 after either.

There are two ways to be rid of them:

- **The usual one is a clean-up of the live store, each day** (`artio-keyringd clean`, ADR 0005). It
  overwrites what is left in the pages, lets the old log go on both hosts, and says that the keys
  are gone only after a search of the files has found none.
- **A rotation of the operational KEK, with the old one destroyed everywhere,** makes every
  remainder useless, in the files, the log and each copy made of them. Nobody has to rotate for
  an erasure; it is what reaches copies that the clean-up cannot, such as old base backups. For a
  retained copy that was purged the same holds of the restricted KEK.

Where neither has been done yet, an erasure has destroyed the key for every query and every
`pg_dump`, and not in the files under the database.

## Since: the dumps, and two dates

A `pg_dump` from before an erasure has the wrapped key. Artio's installer makes one each night and keeps
the newest 30. `vault_dump` has a row for each: its number, and by name the erasures and purges that it is
the first dump without. When no place that keeps dumps has one with a lower number any more, the row gets
its date, `older_gone_at`. So a person's key is gone from the dumps on the first such date from that
row on; a later one will do, as it says more.

An erasure then has two dates: gone from the live store (ADR 0005), and gone from the dumps that Artio
keeps. The answer to `POST /v1/erase` has both, when the person is erased once more. Without a date it
says that there is none. Copies that others made are in neither.

**The rows are evidence.** A row is written before its dump begins, with no date. It comes after every
number there is, names what there is, and nothing that an earlier one named. Its date is written once.
Nothing else is changed, and nothing deleted. A trigger holds everybody to that, the owner of the table
too, which the installer logs in as. Whoever may drop the trigger can still get around it: it keeps a
mistake out, and not the owner.

**The times are the database's own,** whatever is given for them. A date is refused that is before the
dump began, or before an erasure or purge that the row names. That happens when a clock was ahead at
the erasure and is right again, and it lasts until the clock has passed that time: an hour for one that was
an hour ahead. The error names the erasure and its time. A later row can be dated meanwhile, and says the same
for everybody else. The answer for that one person says that there is no date yet, until there is one
that is not before the erasure. If the time of an erasure is years ahead, it says so for years. The key is gone from
the dumps all the same: that is decided by the numbers.

**Two runs at once** come one after the other, and the second is refused what the first one named. So the
row is written in a transaction of its own, with Postgres's usual isolation, READ COMMITTED.

**Whoever writes the rows** commits each one to the standby too before its dump begins, so that a failover
does not have the number used again, and makes the dump on the primary.

**The vault knows the places itself.** `dump_target` has each one that may keep a dump, by its id, from before the
first dump goes there. So a host that was the standby until now knows them too. A date has to name the
places that answered that they keep no older dump (`vault_dump.answered`). It is refused while one that is known is
missing, and the error names it. The answer to an erasure has the ids of those that its date waits for, under
`dumps.waits_for`.

**A place that is gone** cannot be asked. Then the dates wait, until an operator says that nothing is left there. That
is a person's word, and a wrong one brings a date too early. So it is written down in `dump_word`, with who
said it of which place and when, once and for good. The place is given up by that; if it answers again, the word was
wrong, and a date with it is refused. Each date has the words that there were (`vault_dump.relied_on`), and
the answer to an erasure names all of them under `dumps.operators_word`; one too many does no harm. For a
date from before they were recorded it says that. The name is as it was given, and whoever has the
vault's login can write any: compare it with the audit log on the operator's machine.

**A vault that went back to an older state** does not know of a place that came later, nor of a word. Nothing in it
looks as if something were missing. So `vault_database` has every database that it has lived in, and with more
than one the dates wait for the word `unknown`: that there are no dumps but at the places in `dump_target`.
Going back again asks for it again. A dump that is read into a new database is noticed by the database
itself. One that went back in place, by an image, a base backup or a dump read into the same database, looks
the same to it. The nightly run notices that by a dump that has no row in `vault_dump`, and writes it down
in `vault_database`. If no place shows such a dump, nobody notices. Whoever put it back says so, with
`estate.sh keyring-dumps restored`, or without the installer on the primary, as the login that owns the tables:

    INSERT INTO vault_database (database)
    VALUES (vault_database_here() || ' put back in place, said by <who> at ' || clock_timestamp());

The name of the database has that of the server in it, so the vault's login needs `EXECUTE` on
`pg_control_system()`. Everybody has it, unless somebody took it from `PUBLIC`. Without it no dump gets a row or a
date. An erasure is not held up by that, nor by anything else that only fills its answer. That is read when
the erasure is done, and the answer says what could not be read.

### After a restore from a dump

The table comes back as it was when that dump, say number 50, began: with the rows up to 50 and the dates
until then.

- **The dates that came along stay true.** They speak of dumps with lower numbers than theirs, and those
  are gone.
- **A date that was written after dump 50 is missing.** It is written again, and later than it was. That
  is the safe side.
- **People who were erased after dump 50 are there again, with their key,** in the live store and in dump 50.
  Their erasure did not come along, and so no date of it either. What they were told before, that the
  key is gone from the live store, is not true any more from the restore on. They have to be erased
  again; whoever restores needs the list of them from elsewhere.
- **Erased again, they have a new erasure without a date.** Its first date can only come after a clean-up of
  the new servers, and after every dump older than the first one without it is gone, dump 50 among them.
  No date from before the restore is taken for it.
- **The numbers go on above every dump that is kept anywhere,** and not above 50: dumps 51 to 60 are of the
  time before, and a second 51 could not be told from the first. The table cannot see those, so
  whoever writes it has to.
- **The dump that was restored may be kept longer elsewhere,** by whoever brought it. Such a copy is no dump
  that Artio keeps, and no date speaks of it.

## Consequences

Erasure durability is a property of key lifetime, not of database retention,
and the two can now be reasoned about separately. Adding backups to Artio Keyring
does not weaken erasure so long as the retirement window is kept shorter than
the backup retention.

The thirty days is a commitment made by whoever operates the vault, and this
records it and makes it observable rather than enforcing it — the vault cannot
know when a version *became* retirable without recording that moment, which
would need a schema change this does not make. What it can say, and now does,
is which versions are retirable right now.

Rotation gains a reason to finish. A rotation left part-way keeps its
predecessor alive indefinitely, and that predecessor is exactly what a restore
would need to undo the erasures made since.
