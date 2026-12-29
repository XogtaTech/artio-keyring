# 6. A second look at the rows, that needs no transaction's age

Accepted, 2026-12-28, and in v1.9.0. Proposed on 2026-12-27.

What is accepted is what was built, reviewed and is tested with PostgreSQL 17 and 18 in each pull request: when a page is good, the
rounds, the record of the last look, and the standby's part ("How it is tested"). How long it takes on a large vault is
calculated, and the points under "Not measured" are open.

## Context

A key that was dropped is still in the old version of its row. Before `artio-keyringd clean` says that it is gone, no
such row may be left in the vault's two tables (ADR 0005). The look that finds one judges by the transactions that a
row names: whoever replaced it before the run should be gone after `VACUUM`. For a form of a key without a note that
look stands alone. That is one from before a rotation of the KEKs, one that was rolled back, and those of people who
were erased before the vault had notes.

It can be deceived. Built and seen: a transaction whose view is from before an erasure locks the old row `FOR KEY
SHARE` after the run took its numbers. Postgres gives the row a new group of transactions with the old change in it,
the look takes it for young, and the row with its key stays. The run has to overlook that transaction for it, and
nothing in the vault locks that way. Still, one check should not be all there is.

## Decision

A second look, beside the first and not instead of it. It asks Postgres instead of judging by numbers: **a row that is
in the table's file, and that a new reader does not see, was left there or is only just being changed.**

### One page

1. A checkpoint, so that the file has all from before the run.
2. The page is read from the file. Of each row: its place, and the transaction that made it (`xmin`, as it stands
   there).
3. The tables' owner asks for `ctid` and `xmin` of the rows that are seen at these places, by going through the table
   or by place, never through an index.
4. If each row of the page is among them, **the page is good.** A row that is not is a suspect.

The reader's view is always from after the page was read. A row that was left is seen by no new reader, so a page with
one is never good. The other way round a page can look worse than it is, never better. That rests on each question
being a statement of its own with a new view: `READ COMMITTED`, no transaction around it, whatever the login's default
is. And the erasures that a run is about were visible before it took them on.

**What was not read whole and understood is not good.** A file that is missing or shorter than the server says, a page
whose header is none, a line pointer that leads out of the page, a row that is too short to be one: each keeps its
page from being good. A page of zeros is one that is not in use yet, and is good. Pages that are missing are good only
when the server says, asked after the reading, that the same file is that short now.

**It is the same file all the while.** A rewrite of the table makes a new one, and then all pages are to be looked at
from the start. So the file's name is asked for before and after each round, and once more under the lock with which
the pass begins.

### The rounds

Beside steady work there are always suspects: rows that were changed a moment ago. So there are rounds. The primary
has a `VACUUM` and a checkpoint, and both sides look at the pages that are not good yet.

How many are changed just between the `VACUUM` and the look is for the work beside it to say. Measured, with some thousand
people out of 100,000 changed in each second: up to half of the pages stay over from one round to the next, on 17 and on 18.
Each round has its own chance, and a longer pause before it changes nothing in that. So no number of rounds is enough for
every vault. The time decides,
30 minutes after the first round, and what is left is named then. There is a pause as long as the round was, up to a minute.
So no more than half of the time goes to this, unless a round takes longer than that.

**A row that is the same one in eight rounds, and for a minute, is another matter.** Steady work leaves another row each time. This one is held, by
an open transaction or a reader on its page, and the run is pending at once. Tried in thought and not built: a lock on the
rows of the last page, for the time of a `VACUUM`. It writes a lock into each of them, which is what can deceive the first
look, and holds up whoever changes these people. In the vault no page is changed all the time: a new person goes to the last page
until that is full, and a rotation comes by once.

**A page has to be good only once in a run.** What a run is about is older than the run. If the page has none of it
left at one moment, it gets none later: no new version of a row has an old form of a key, and rows do not go from one
page to another but by a rewrite of the table. What a later change leaves is of a later erasure, and of the next run.

**It comes before the pass over the free space, and not after it.** Postgres tidies a page when somebody changes it:
the old row is gone then, and its bytes stay in the page. Seen: after that this look finds nothing, and the key is in
the file, on both sides, after a `VACUUM` too. The pass overwrites it, if it comes later. A row that was tidied away
before the look is no concern of this look and is one of the pass; one that is there makes the page a suspect.

The pass of a run may begin only when the look of the same run is through on both sides. One that goes on from an
earlier run covers that earlier run alone, as today.

### Where it begins the next time

At the pages that changed since it was last through. That place in the log is its own and not the pass's, and each
side has one, for its server, timeline and file. It is taken before the first round and written only when every page
of that side was good. With the pass's place a run that ended early could lose pages.

### What it does not fall for

- **A place that was used again.** Between reading and asking the old row can go and a new one get its place. Its
  `xmin` is another one, so it does not count for the old one.
- **A page that is marked wrongly as visible to everybody.** Postgres shows all its rows without a look at them, and
  the mark in memory can be another one than in the file. So a row that says that it was replaced is a suspect on
  every page, also when it is seen, unless the transaction that it names is known to have been taken back. That is
  asked of Postgres (`pg_xact_status`, and `pg_get_multixact_members` for a group). No answer is an answer against the
  page.
  Such a page also shows a row that was rolled back, which is a form of a key without a note. So a row whose maker is
  known to have been taken back is a suspect too. Here no answer is none against the page: of old rows Postgres may not
  know it any more.
- **The clean-up's own changes.** It fills free space with a change that it takes back, so that a row names a
  transaction that never was. On the primary somebody notes that at the row, and without checksums the note is not in the log. A
  standby may never get it. Without the question above such a page would be a suspect there in every run.
- **A row on its way.** One that is not committed yet is seen by nobody. The page is a suspect until it is.

### The standby

It answers readers too, so it does the same by itself: its own files, asked of its own server. That is better than to
conclude from the primary, as its files can differ, after a failover or an older image. Only the primary's `VACUUM`
takes rows away, so **the rounds are common to both.** Alone it does not settle: seen, with 1,800 pages that were
never good.

- It is asked only once it has replayed the run's beginning and the round's checkpoint. One that is behind still shows
  a row that was erased, and its page would be good. Its own checkpoint does something only after a new one of the
  primary's.
- A look can be cancelled when the replay needs a row's place (`max_standby_streaming_delay`). It is for few pages,
  and is made again.
- With somebody who reads there for long, the replay waits, for ever if that setting is -1. With
  `hot_standby_feedback` on, the old rows stay on the primary as well. Then pages do not get good, or no answer comes.
  The wait has an end: 30 minutes for all the rounds of a run together, as Artio's installer waits two
  hours at most for the whole run. Every other question comes with the log too: when the standby has not gone on with that
  for 30 minutes, the run is pending. What is said points to whoever reads there.

- **Two releases, during an upgrade.** A standby's side of an earlier release does not know this look. The run asks for that at
  its beginning and is pending until both hosts have the same release. A primary of an earlier release does not ask for it.

### Whose word it is

The answer comes with the rights of the tables' owner, as all that is asked of these tables (ADR 0005, "Whose
rights"). A stolen login can spoil it, as it can write the evidence. The first look does not ask that login. That is
one more reason to keep both.

## What it costs

Measured with a prototype on a virtual machine with 8 threads and a fast disk, with rows as the vault has them, 47
people in a page. For 50 million it is calculated from that.

| People | The table's file | One worker | Four workers |
|---|---|---|---|
| 5 million | 0.9 GB | 2 s | 0.6 to 0.8 s |
| 20 million | 3.5 GB | 7 to 9 s | 3 s |
| **50 million (calculated)** | 9 GB | 20 s | 8 s |

On a disk that reads 200 MB in a second the reading alone takes some 45 s for 50 million. All pages are looked at in
the first run, after a rotation, and when the server or the file is another than before. Otherwise only those that
changed since the last run: 20,000 of them, all over the table, took 1 s.

How it settles, on the primary with 5 million people:

| Changes in a second | Good after | Others were slowed by |
|---|---|---|
| 5,000 | 4 rounds | not told apart from chance |
| 20,000 | 7 rounds | 5% |
| 27,000, as fast as it went with 16 at once | not after 8: 140 pages were left | 23% |

On a pair with 1 million people, both sides together: 3 rounds with one at work, 4 with four, 5 with eight.

**Not measured:**
- `VACUUM` at 50 million people. Each round has one. With many rows to take away it goes through the indexes too, and
  may well cost more than the look. That is for the big server.
- A standby that readers use, and one that is far away.
- `retained_copy`. It is smaller and changes less.

## How it is tested

On a pair, by cases of `make test-clean` of their own. For most of them the test builds a program that leaves
one check out, and says so loudly. That shows that the check is needed. It takes a build tag that only the test sets. In
every other program there is nothing that a flag, a variable or the linker could set.

| Case | With the check | Without it |
|---|---|---|
| The old row with the lock from above (`looks`) | good in the third round, once the lock is gone | said to be gone, and the key is in the table's file |
| Somebody tidies the page (`tidied`) | the key is overwritten | with the order turned round: said to be gone, and the key is in the file |
| A run that ended early (`again`) | the next one sees the page again | with a record for a side that was not good: said to be gone, and the key is in the file |
| A change that was taken back, on a standby without the note of it (`standbynote`) | good in the first round | a suspect, until a `VACUUM` brings the note |
| Two pages marked wrongly as visible to everybody, with an erased row and with one that was rolled back (`marked`) | both suspects, and good in the fourth round: that `VACUUM` goes to every page | not tried |
| A rewrite between two rounds (`rewritten`) | all pages again, and pending because of it | not tried |
| A standby that is held behind (`behind`) | before the erasure and after it: pending, and clean when it goes on | not tried |
| Somebody who reads on the standby (`readers`) | clean if the replay goes first; otherwise pending until they are done | not tried |
| Links all the while (`linked`) | it gets through, four times of four | not needed |

`standbynote` and `marked` need a Postgres without checksums. With them (the default from Postgres 18)
no such row came about in 45 tries, as the log then brings the note too, and a page that was changed on the disk is refused.

Without a database: a file that is missing or too short, a page with a broken header, a line pointer that leads out of
the page, and a place that was used again between reading and asking.

## Considered

- **Notes of the older forms, written by a rotation:** some 100 bytes for each person, 5 GB at 50 million, and none
  for what was rolled back.
- **A full pass after each rotation:** it rests on the first look, so it is no second one.
- **To compare the page's place in the log before and after:** it was in the first sketch. It is not needed, as the
  reader's view is from after the page was read, and beside steady work it would call most pages unknown.
- **`pageinspect`:** it needs an extension and Postgres's superuser, and shows what is in memory and not what is in
  the file.
