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

A run is about the notes and erasures that it sees when it begins, each marked with the run's number
in the commit that begins it. Numbers are given out before a commit, so "all up to the highest" would
take in an erasure that commits later and was never searched for.

**The search is the proof** for the form of a key that was dropped; for older forms see "What no note is of".
How the bytes are overwritten depends on how Postgres lays out a page.
Should a later version do that differently, the search finds the key and nothing is claimed.

### The note

What drops a wrapped key, an erasure, a purge or the replacement of a retained copy, writes a note in
the same transaction: one-way marks of five separate stretches of 12 bytes. A piece of 23 bytes or
more has a whole stretch in it, wherever it is from, and is found. What is not found is at most 22 of
the 60 bytes in one piece. Several such pieces could lie apart; the overwriting leaves none, as it
fills the free space whole, but for the up to seven bytes between two rows.

The stretches do not overlap. With a mark for each place where a stretch can begin, whoever has ten
bytes guesses the next one, looks at the next mark, and has the whole key in no time.

### Overwriting

A transaction updates one live row of the page so that it fills the free space with zeros, and is
rolled back. Nobody sees the row; the zeros are in the page, and the log takes them to the standby. In
a page without a row, rows are inserted and rolled back. Only single rows are locked.

It needs what `VACUUM` leaves: so it waits until no transaction from before the run is left, which could
still see what was erased or be rolled back and leave a form behind, and then runs one. `VACUUM` passes
by a page that somebody has in use, and says nothing of it. So each page is looked at for rows that
should have gone, and one that has any is not done.

A row says in two bits whether it was committed, and these are written later, by whoever reads it. On
a server that was a standby, or crashed, they can be missing from every row, on pages where `VACUUM`
does not go as everybody sees all of them. Then a run asks for a `VACUUM (DISABLE_PAGE_SKIPPING)`, which
goes to each page and sets them. It cannot hide a row that it left: that one says that it was replaced,
or still has no such bit.

A lock keeps other VACUUMs and rewrites away, so no row goes to another table file meanwhile. Pages
that changed during the search are read again after a checkpoint, four times at most: a page that
people write to all the time never stops changing. That hides nothing. Nothing moves what is in a
page's free space: it is there at the same place, where a look that reads the page whole finds it, or
it was written over.

### What no note is of

A note is of the last form of a key. Others can be in the free space: what a transaction wrote that was
rolled back, what was there before a rotation, what an earlier release dropped. So a run overwrites the
free space of **both** tables wherever anything is in it, on every page that changed since the last pass,
on whatever side. The first pass goes over all pages, and may take several runs. There is evidence
only for erasures from before a pass that is through, over `subject` and `retained_copy` alike. So it
does not matter which KEKs the vault, or one of its daemons, still holds.

"Changed since" compares places in the log. That holds for one database, one timeline, one file of the
table and the same servers, which are written down with the pass; when any of them is another, a pass
goes over every page. In a vault restored from a dump the log begins lower, and every page would look
unchanged. An older image of the same server needs none: the pass in it is as old as its pages. The
place is taken before the run's number among the transactions, so a row that is replaced in between
is on a page that the next pass looks at.

On a page that people write to, something comes into the free space all the time. What counts is what
was there at the first look: it stays in its place or is written over, so a byte that was ever another
one is gone for good.

**For these forms one check stands alone.** The form that a note is of is looked for twice: no row may be left that
`VACUUM` should have taken, and the search finds it wherever it is. A form without a note is found by no search. It
is gone when no such row is left and the free space was overwritten, so everything rests on the look at the
rows. That is so for a form from before a rotation of the KEKs, for one that was written and rolled back, and for
whoever was erased before the vault had notes.

**What that look relies on.** A row says which transaction replaced it, and one from before the run is a row that is
left. Where several transactions are at one row, as when a link locks it and then changes it, the row names a
group of them (a MultiXact), and the look counts a group as younger than the run when its number was given out
after the run had waited for all older transactions. That is right as long as an older change cannot get into a new
group. Postgres does that in one case: somebody locks the row `FOR KEY SHARE`, with a view of the table from before
the change. A foreign key does so, and there is none here, on purpose. Nothing in the vault locks that way, and a
test keeps it so (`TestNoForeignKeyLeadsToTheKeys`). That test sees the schema and the code, and not a vault in use.
What is left is somebody who works on the tables by hand, with `psql` or any program that has the login: a
transaction whose view of the table is from before the change, that the run did not see as it asked for the open ones,
and that locks that very row `FOR KEY SHARE` after the run took its number and before `VACUUM` gets there. Then the run
would say that such a form is gone while it is there, and no later run looks at that page before it changes. **So do
not lock rows of `subject` or `retained_copy` that way, and do not add a foreign key to them, by hand.** A table that is
not the vault's keeps erasures waiting anyway, one with such a key too.

A full pass after an upgrade or a rotation would not add a second check. The first run goes over every page
anyway, and a rotation changes each row but those whose key does not open, so that the next pass looks at its page.
Both rest on the same look.

Notes of the older forms were considered. A rotation would write one for each person, some 100 bytes, which is 5 GB
at 50 million people, for the few who are erased later; and what was rolled back leaves no note either.

**An index file that the vault does not know of.** A daemon can meet one, copied there or from an image, while no standby is
in sync; then it may write nothing (one commit would put an old primary ahead of the new one). So it leaves a note on its
host first, which `clean` reads (`remains/hostnote.go`). It relies on that only where `clean` of its own cluster has left a
sign there, and removes the file otherwise. The note goes only when a standby in sync has the vault's row about the file: a
row that the primary alone has is lost in a failover. A daemon that serves a standby can never write such a row. When it
says in a run that its file is clean, `clean` takes the file's place from the note and writes the row on the primary.
A note changes nothing that the vault knows already: with another place for the same name the run is pending. And where the
file is not there, its note goes only if the file's own name (`<file>.name`) is: an empty directory can be a disk that is not
mounted.
The index file's name counts together with its place, so a copy with the same name
gets one of its own and the vault asks for both. **Not told apart:** two hosts with one name and one path, of which one
daemon is on each server. A release before this one leaves no sign, so while the two hosts are of two releases the daemon
beside the older one relies on no note. Who goes back to
such a release has to look at a note that is there by hand, and to remove `clean/sign` on that host: a daemon of this release
would still rely on it, and the older `clean` reads no notes.

**Later:** a second look that needs neither a note nor the number of a transaction. On a page that has not changed since,
every row that has a key must be one that Postgres shows to a new reader. Any other was left there. For whoever
builds it:

- A page that has changed counts as not looked at, and never as good. Beside steady work those are the ones that matter.
- The file can be older than what a reader is shown. So: a checkpoint, read the page, ask, another checkpoint, and the
  page's place in the log is still the same. Otherwise somebody who was erased just then looks like a row that was left.
- Ask by the row's place (`ctid`) or by going through the table, and not through an index.
- The answer comes with the rights of the tables' owner, and is that login's word. A page that is marked wrongly as
  visible to everybody would be believed too.

### Where else a form can be

The pass is over the vault's two tables. Forms that no note is of can be elsewhere on the server, and
each such place is closed:

- **`pg_statistic`.** Releases before v1.7.0 let Postgres copy wrapped keys into it. Deleting them left the
  bytes, in its TOAST file too. A run writes it anew with `VACUUM FULL`, once for a pair of servers and
  again with each new pass over everything, in the vault's database and in `postgres` and `template1`.
  It is done with nobody left who could see what was deleted, as `VACUUM FULL` takes along what an old
  snapshot sees; the new file is looked through for such rows, and the old one has to be gone on both
  servers. Planning any query reads this table, so the run waits two seconds for the lock and is then
  pending. It takes Postgres's superuser, which the clean-up has on the host and the daemon does not
  need. If a column with keys has statistics again, that is pending as well.
- **Any table that is not the vault's,** in its database or in Postgres's own, with materialized views and
  large objects: pending, by name. A key can be in a column of any type, so none is looked at.
- **A lock on one of the vault's tables** that is not free within ten seconds: pending, with who has it. The
  daemon's login can lock its own tables for as long as it likes. It can also hold a run up with
  code of its own on them that sleeps; that is not bounded.
- **Any other database of the server:** pending, by name. After a restore that is the one set aside.

The way out is to drop it, and no word of an operator replaces that. Dropping a database removes its
directory on both servers at once; a run looks that none is left over. What the log has of it goes
with the log.

### The log

While the log goes, `wal_keep_size` is 0 and `wal_recycle` off, on both sides, from a file under
`/run`. The log is switched past every file that either side had, so that the one in use was made anew:
Postgres uses old files again, with their old contents in them until it gets there. Checkpoints then
remove the rest. The proof is here, as the log is compressed and cannot be searched: no older file is
left, every file ahead of the log has only zeros, and so has the one in use behind the log's end; and
the server has not read its configuration again since the settings were set, so they held throughout.

**A run that is killed leaves the settings in force** until the next run takes them back or the host
restarts. The server then keeps no log beyond what its slots need. Whoever checks an installation
(`verify`) has to look for that file while no run is at work. A run takes them back only once it has the
lock, as before that they may be those of another run.

Afterwards both sides have their last checkpoint in the same file and all log from there on, which is
what a comparison of the two after a failover needs. With thousands of files to go through (84 ms each
with 825, measured) a run stops after its time and the next one goes on.

### The two hosts

One program is on each. The primary's writes what it asks into `clean_ask`, which reaches the standby
like all else. The standby's answers through `clean_answered`, the only thing its login may do. An
answer counts for the run at work, from the same database and timeline, at the place in the log that
was asked for or later, and from the standby's address. That function runs with its owner's rights, so
it names the schema of each table: the caller's temporary tables could stand in for them otherwise. A
failover voids the run.

The standby's program stays connected to the primary while it is at work. When it is not there, the run
ends and says so. Ending the run before and beginning the new one is one commit, so that the standby's
never finds nothing to do in between.

The program runs as the account that Postgres runs as, and reads the files itself. It holds no KEK.

### Whose rights

The daemon's login owns the vault's tables, and the database. So whoever has that login can put code on
them: a trigger, a rule, a default, a check, an index on an expression, a view in the place of a table, an
operator that is found first. Code like that runs with the rights of whoever reads or writes the table.
With one session, as Postgres's superuser, the clean-up would have given a stolen login every command on
both hosts. Tried on both, it did.

So the program has two sessions on each host:

- **As the login that owns the tables,** for each query that names one. It is a login of its own, over
  the socket or with the daemon's DSN. The superuser's session looks who it is, and that it is no
  superuser. `SET ROLE` would not do: the code can take it back. Nor would a function with fewer
  rights: a deferred trigger runs after it, at the commit.
- **As Postgres's superuser,** for the checkpoints, the settings, the log, the places of the files, the
  catalogs and `pg_statistic`. It names none of the vault's tables in a query, and looks for every
  name in `pg_catalog` alone, whatever path the database has been given.

What the first one brings back is that login's word: it can spoil the evidence, as it can write it.
It cannot get more rights. The triggers that guard the evidence stay in force for both.

### What keeps an erasure waiting

- **A server that has not answered,** whatever it is now. The disk of one that is away has the key. The
  standby whose slot is not in use is one, and so is every server that an earlier run saw: after a
  failover the old primary too.
- **Anything else that takes the log or the files:** a slot that belongs to no standby, a receiver without
  a slot, a standby of the standby. The run names it.
- **A second standby.** This release looks after one.
- **A daemon's index file** (`-index`), and every file beside it that a build has left. An erasure zeroes the
  record in the file that the daemon has mapped. So in each run every daemon with such a file zeroes
  the records of the erased in all of them, searches them, and says so. One that it cannot read or
  write is not clean. `-build-index` writes down that there is a file before it writes any of it, so one
  that no daemon has served yet keeps it waiting as well. That needs the primary's database, so it
  is refused at a standby's.
- **A pass over the tables that is not through,** or a page that somebody has in use each time.
- **The bytes are in a live row** of the vault. Then a copy of the key is in the live store, and to say
  otherwise would be wrong. The run names table and row. Whoever wrote it had the wrapped key: find
  that out, delete the row, run again.

### The name of a place

A slot's name does not follow a failover, and a host's or a container's changes. So each server and
each index file has a name made once and kept where it is: in the data directory, and beside the
file. A copy has another one: `pg_basebackup` leaves the first out, and each says which file on the disk
it was written to. A standby that is made anew has therefore a new name, and the one before it is
asked for until somebody says what became of it. An image of a whole disk has the same name; two
servers with one name keep a run waiting.

### What only an operator knows

That a server is lost for good, no program finds out. An operator says so on the primary's host, with a
name: `clean -forget server:<name> -by <who>`, or `index:<name>` for a file that was deleted. `clean_word`
has who, what and when. The run names what it relied on (`clean_run.relied_on`), and so does each erasure
(`erasure_event.live_store_relied_on`), with every word that there was. The answer to an erasure has them
already, as `operators_word`.

### Index files that a new one took the place of

An index file has the wrapped key of everybody who was there when it was built, of those too who are
erased later. So has each file that a build makes on the way. **None of them is removed before it is
overwritten with zeros, and those are on the disk.**

- The build gives the old file a second name, `<file>.old-<number>`, before the new one takes the first.
  At every moment there is a whole file under the name in use.
- It is overwritten when no process has it open. A daemon says so with a lock, which ends with it.
  On Linux the kernel is asked too, so an older daemon that knows no locks is seen as well. It does not
  say so to everybody: not to an account that neither owns the file nor has `CAP_LEASE`, and not on every
  file system. Then the file counts as not in use, and is overwritten under such a daemon. That finds nobody in
  it from then on and asks the database. A
  daemon that still serves from it goes on with it. It is overwritten when that has ended, by the next
  daemon that starts, the next build or the next run.
- Nobody's evidence waits for that. In an old file that is still in use the records of the erased are zeroed.
- After a crash the names are still there, and whoever comes next goes on.
- No link is followed, and no file with a second name is overwritten: the directory belongs to the account
  that serves the file, and a build may run as root.
- To be rid of an index file: `artio-keyringd -index <file> -delete-index`, and not `rm`.

**What an overwrite does not do.** An SSD puts the zeros into other blocks and keeps the old ones until it needs
them. So does a file system that copies on write (Btrfs, ZFS), and a snapshot of a disk or a virtual
machine keeps them too. There the old contents stay for a time that nobody can say. Files that were
replaced before this release are deleted already, and nothing overwrites them.

**Later:** a key of its own for each index file, kept in the database and destroyed with the file. Then what is
left of one in free blocks opens nothing, whatever the disk does. It changes the file's format.

## What the date says, and what not

**It speaks of files, and not of the free blocks of a disk.** Postgres deletes the old files of its log and does
not overwrite them, and what this vault overwrites can stay on an SSD, as above. An encrypted disk
covers that, and a vault's hosts should have one. The answer to an erasure says so.


`live_store_gone_at` is when the person's key, as the vault served it, was proved to be gone from the
files and the log of both hosts. **With a retained copy that is not all there is of the person's
key.** The copy is kept by law or by a contract, under the restricted KEK, in a live row, and opens what
the key opened. The date says that no *other* form is left, former ones of that copy included. When
the copy is purged, that gets a note, and the next run removes what is left of it.

## Consequences

- A retained copy is no longer made anew at each load. Each time left the form before it behind.
- The evidence covers the live store on both sides. It does not cover directories set aside, base
  backups, images of a disk, or logs that were shipped elsewhere. Of the free blocks
  of a disk it says nothing (above).
- **What was taken out of the server is beyond the clean-up:** a dump, a `COPY` to a file. That is what the
  30 days are for, after which none may be left (ADR 0002).
- A copy of a table that was made, read by an `ANALYZE` and dropped, all between two runs, has left what
  it had in `pg_statistic`. The last form of a key is found there; one from before a rotation is not.
- The server is the vault's alone. A database or a table of anybody else keeps every erasure waiting.
- A dump has the notes unless told otherwise: `pg_dump --exclude-table-data='erased_note'`.
- **An index file from a release before this one** that no daemon of this release has opened, and that
  `-build-index` has not written again, is known to nobody. Build it anew or delete it at the upgrade.
- An old primary is known from the first run on. One that a failover left behind before that is not.
