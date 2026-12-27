# 6. A second look at the rows, that needs no transaction's age

Proposed, 2026-12-27. For the version after v1.8.0. Nothing of it is in the product yet.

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
one is never good. The other way round a page can look worse than it is, never better.

### The rounds

Beside steady work there are always suspects: rows that were changed a moment ago. So there are rounds. The primary
has a `VACUUM` and a checkpoint, and both sides look at the pages that are not good yet. After eight rounds the run is
pending and names what is left.

**A page has to be good only once in a run.** What a run is about is older than the run. If the page has none of it
left at one moment, it gets none later: no new version of a row has an old form of a key, and rows do not go from one
page to another but by a rewrite of the table. A rewrite makes a new file, and then all pages are to be looked at
anew.

**It comes before the pass over the free space, and not after it.** Postgres tidies a page when somebody changes it:
the old row is gone then, and its bytes stay in the page. Seen: after that this look finds nothing, and the key is in
the file, on both sides, after a `VACUUM` too. The pass overwrites it, if it comes later. A row that was tidied away
before the look is no concern of this look and is one of the pass; one that is there makes the page a suspect.

### What it does not fall for

- **A place that was used again.** Between reading and asking the old row can go and a new one get its place. Its
  `xmin` is another one, so it does not count for the old one.
- **A page that is marked wrongly as visible to everybody.** Postgres shows all its rows without a look at them. So a
  row on such a page that says that it was replaced is a suspect, whatever is seen.
- **A row on its way.** One that is not committed yet is seen by nobody. The page is a suspect until it is.

### The standby

It answers readers too, so it does the same by itself: its own files, asked of its own server, once it has replayed
the primary's checkpoint. That is better than to conclude from the primary, as its files can differ, after a failover
or an older image. Only the primary's `VACUUM` takes rows away, so **the rounds are common to both.** Alone it does
not settle: seen, with 1,800 pages that were never good. A look there can be cancelled when the replay needs a row's
place (`max_standby_streaming_delay`); it asks for few pages at once, and again.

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

## Tests that it needs

- The old row with the lock from above: pending, and good once it is gone. On the primary, and on the standby by
  itself.
- The page that somebody tidies between the two: the key is overwritten before anything is said to be gone. With the
  order turned round this has to be red.
- A place that is used again between reading and asking.
- A page with the mark that everybody sees it, set wrongly.
- Links and erasures all the while, on both sides: it gets through.
- Each with the first look taken out, so that this one is tested and not the other.

## Considered

- **Notes of the older forms, written by a rotation:** some 100 bytes for each person, 5 GB at 50 million, and none
  for what was rolled back.
- **A full pass after each rotation:** it rests on the first look, so it is no second one.
- **To compare the page's place in the log before and after:** it was in the first sketch. It is not needed, as the
  reader's view is from after the page was read, and beside steady work it would call most pages unknown.
- **`pageinspect`:** it needs an extension and Postgres's superuser, and shows what is in memory and not what is in
  the file.
