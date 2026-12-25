# 5. An erased key leaves Postgres itself

Proposed, 2026-12-25. Implemented by `artio-keyringd clean`.

## Context

`dek_ct = NULL` writes a new version of the row. The old one, with the wrapped key in it, stays in the
free space of the table's page and in the write-ahead log, on both sides of the pair. Whoever has the
files and the KEK of that time can still open it. A `VACUUM` frees the space and does not overwrite
it: of 100 erased keys 25 to 95 were still whole after one. `VACUUM FULL` locks the table for as long
as it copies it (197 s at 50 million people, measured), and with an older snapshot open, even of
another table, it copies erased keys as well.

Rotating the operational KEK and destroying the old one makes every remainder useless (ADR 0002).
Doing that every 30 days was rejected: it takes custodians and an approval each time.

## Decision

A run, once a day and on demand, finds each remainder, overwrites it where it is, lets the old log go
on both sides, and searches again. Only an empty search on both sides writes
`erasure_event.live_store_gone_at`.

**The search is the proof.** How the bytes are overwritten depends on how Postgres lays out a page.
Should a later version do that differently, the search finds the key and nothing is claimed.

### The note

What drops a wrapped key, an erasure, a purge or the replacement of a retained copy, writes a note in
the same transaction: one-way marks of five separate stretches of 12 bytes. A piece of 23 bytes or
more has a whole stretch in it, wherever it is from, and is found. A shorter one is 22 bytes of 60 at
most, and no key.

The stretches do not overlap. With a mark for each place where a stretch can begin, whoever has ten
bytes guesses the next one, looks at the next mark, and has the whole key in no time.

### Overwriting

A transaction updates one live row of the page so that it fills the free space with zeros, and is
rolled back. Nobody sees the row; the zeros are in the page, and the log takes them to the standby. In
a page without a row, rows are inserted and rolled back. Only single rows are locked.

It needs what `VACUUM` leaves: so it runs one first, and waits until no transaction is left that could
still see what was erased. A lock then keeps other VACUUMs and rewrites away while it searches, so
nothing changes its page. Pages that changed during the search are read again after a checkpoint.

### The log

For the length of a run `wal_keep_size` is 0 and `wal_recycle` off, on both sides, from a file under
`/run` that a restart of the host takes away. The log is switched past every file that either side
had, so that the one in use was made anew: Postgres uses old files again, with their old contents in
them until it gets there. Checkpoints then remove the rest. That no older file is left, and that there are only
zeros behind the log's end, is the proof here, as the log is compressed and cannot be searched.

Afterwards both sides have their last checkpoint in the same file and all log from there on, which is
what a comparison of the two after a failover needs. With thousands of files to go through (84 ms each
with 825, measured) a run stops after its time and the next one goes on.

### The two hosts

One program is on each. The primary's writes what it asks into `clean_ask`, which reaches the standby
like all else. The standby's answers through `clean_answered`, the only thing its login may do. An
answer counts for the run at work, from the same database and timeline, at the place in the log that
was asked for or later, and from the standby that commits wait for at that moment. A failover voids the run.

The program runs as the account that Postgres runs as, and reads the files itself. It holds no KEK.

### What keeps an erasure waiting

- **No standby in sync with its slot in use.** The disk of one that is away has the key.
- **A KEK from before a rotation is still held.** The rotation left an earlier form of the key, with
  other bytes, which that KEK opens. The daemon records at each start which versions it holds.
- **What releases before this one dropped has no note.** Once, all free space of both tables is
  overwritten; a large table takes several runs. Evidence for those erasures waits for it.
- **The bytes are in a live row,** of any table. Then a copy of the key is in the live store, and to say
  otherwise would be wrong. The run names table and row. Whoever wrote it had the wrapped key: find
  that out, delete the row, run again.

## Consequences

- A retained copy is no longer made anew at each load. Each time left the form before it behind.
- The evidence covers the live store on both sides. It does not cover directories set aside, base
  backups, images of a disk, or logs that were shipped elsewhere. Blocks of deleted files are not
  overwritten: the disk has to be encrypted.
- A dump has the notes unless told otherwise: `pg_dump --exclude-table-data='erased_note'`.
- The daemon's own index file (`-index`) is not searched by this; the daemon zeroes an erased record
  in it.
