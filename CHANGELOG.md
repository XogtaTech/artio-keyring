# Changelog

Earlier releases are described on the GitHub releases page.

## Unreleased

### Changed
- **`-migrate` leaves the vault's tables alone for five seconds between its tries to lock one,** and no longer for one. Beside a
  long read, such as a `pg_dump`, the vault's requests stood still for two thirds of the time. It tries for three and a half
  minutes in all, and until now it was one and a half. It also says how to find the transaction that it waits for, one that somebody
  forgot for example. README: run it straight against Postgres, and not through a proxy that pools transactions.
- A link or an erasure that meets other links of the same person again and again answers 503 with `retry-after`, and that
  nothing was done. It was 500, "erase failed". It also waits for a moment between its tries.
- A rotation puts at least 100 keys into a transaction, whatever `-batch` says. With a few in each a request took longer than its
  caller waits.

### Fixed
- **The start said of a KEK that opened none of the rows it was tried on that it "opens SOME of the rows".** It ended with the
  right reason all the same. The line says now that it opens none.
- **A file beside the index whose name only begins as a build's own do is left alone.** A build, `-delete-index` and the start of the daemon
  overwrote and removed every file called `.shardidx-...` in the index's directory. They take only the two names with a number that a build gives.
- **`clean` looks for names in the vault's schema and in Postgres's own alone.** It took the path that was set for the vault's login or its
  database (`ALTER ROLE ... SET search_path`). With another schema first in that, it could have counted in a table of the same name there.
- A rotation during which a key that did not open was erased said that it was left. Now it says how many are left, and
  ends as done when none is.
- A file in the place for the daemons' notes whose name no daemon gives is not shown to an operator as it is.

### Known
- The evidence of `clean` does not see these, and README has what to do about each ("Erased keys in Postgres's files"):
  - **a cloned host** with the same name, and the index file at the same path, when each of the two daemons is connected to another server: one's word
    counts for both. Give a clone another name, and delete its index file, before anything of Artio runs on it;
  - **an index file on a disk that is not mounted:** it looks as if it were gone. Mount the disk before the next run;
  - **after going back** to a release before v1.9.0 on a host: its `clean` reads no notes of index files. Look at the notes that are
    there by hand, and remove `clean/sign` in the place for the notes, so that no daemon of a later release relies on it (ADR 0005).

## v1.9.1

`artio-keyringd` alone has changed. No table and no setting changes.

### Fixed
- **A reveal whose answer was lost on its way was charged to its grant again when the client asked again.** So a run on a poor
  network could be refused (`volume` or `bulk`) before it had revealed what its grant allows. It never revealed more than that. A
  client can number a request now (`X-Reveal-Batch`), and one that is sent again within ten minutes is charged once (README,
  "Authorised reads"). The audit line has a new field, `repeat`.

## v1.9.0

`artio-keyringd clean` now looks in a second way whether anything of an erased key is left in the vault's tables, before it says
that the key is gone. And a wrong path in `-index` can no longer cost a file. The schema of the vault does not change.

### Before you upgrade
- **Until each vault has this version, check that `-index` names the vault's own index file and nothing else,** in the unit of the
  daemon and in every job that builds or deletes the index. The reason is under Security. Artio's installer passes only its own file.
- **Bring both hosts to this release on the same day.** While the primary has it and the standby an earlier one, `clean` gives no
  evidence and says so. Nothing is lost by that: the next run with this release on both hosts gives it.

### Security
- **A wrong path in `-index` no longer costs the files that are there.** `-build-index` took whatever was at that path for the
  index from before and put the new one in its place, and `-delete-index` removed it. So a path that names a key file by mistake
  lost that key file. `-build-index` did so in v1.0.0 to v1.8.1; from v1.8.0 on the file was overwritten as well.
  `-build-index -when-it-pays` and `-delete-index` did so in v1.8.0 and v1.8.1, the releases that have them. In those two, both
  commands and the start of the daemon also overwrote and removed what lies beside that path and is called `<path>.old-...` or
  `<path>.building`, a copy of a key file for one. Up to v1.7.1 `-build-index` alone wrote over `<path>.building`.
  It takes a wrong path that the operator gives, and nobody gets in through it. Now only a file goes that begins as an index does,
  or that has nothing in it, and beside it only what a build has made. Any other is named and stays as it is.

### Added
- **`clean` looks at the rows a second time, in another way** (ADR 0006). It asks Postgres, on both servers, which rows people see.
  Any other row in a table's file is one that was left, or is only just being changed. Until now that was judged by the numbers
  of the transactions alone. Beside steady work it looks again for up to 30 minutes at the pages that are being changed. A
  transaction or a reader that holds an old row for longer than a minute ends the run as pending, and `clean` names the page.
- **An index file that the vault does not know of is noted on its host** before the daemon uses it, for example one from an image of
  a disk, met while no standby is in sync. `clean` gives no evidence while there is such a note and its daemon does not
  answer. The place is `/var/lib/artio-keyring-notes` (`-index-notes`; README says whose it is). Artio's installer makes it, in
  the platform release that brings this one. Without it the daemon removes such a file and reads everything from the database (ADR 0005).

### Changed
- `-build-index` waits up to 15 seconds for a standby that has just connected.
- `clean` names who copies the primary, from where and since when, and says when two daemons answer for one index file.
- `key-set tidy` says what to do with an earlier set that does not open: renew an ended login, or see that the set in use opens
  the vault's rows, keep a copy, and remove the damaged one by hand.

### Fixed
- `clean` could wait for as long as `-wait-run` says, two hours, when somebody who reads on the standby held up its log. Now it
  ends as pending after 30 minutes without progress, and says where to look.

### Known
- A standby with `recovery_min_apply_delay` above 30 minutes ends each run of `clean` as pending.
- Two requests are written in the vault's database also while no standby is in sync: see v1.8.1.

## v1.8.1

**For every vault whose KEKs are in a KMS (`key-set`), of v1.7.0 to v1.8.0.** A vault with hex KEK files is not affected.
Nobody can use this fault from outside. It takes a key file that is damaged on the disk, or a set that was copied in part,
and then the vault's keys can be lost.

### Before you upgrade
Until each vault has this version: activate a set right after it was prepared, and not long after. Keep a copy of the key
directory until the vault has restarted on the new set and `key-set check` opens every key. Give `key-set tidy` only then.
To see that a vault is well now, run `key-set check`, and `artio-keyringd -check-keks` against the rows.

**An upgrade stops if somebody added something of their own with the vault's login**, a view for a report for example. Take
it away before, or give it to another login, in a schema of that login's. The vault that is running goes on meanwhile. The
vault's login needs `CREATE` on its database, which the database's owner has.

### Fixed
- **A key set goes live only when it opens to the vault's keys, and an earlier one is deleted only when the set in use
  has the same keys.** `key-set activate` compared names. A prepared set that was damaged on the disk before it was
  activated went live, and the vault did not start again. `key-set tidy` compared names as well, and could then delete the
  earlier set, which was the last good one. Both now open the sets and compare each key. `retire` does too, when the
  previous KMS answers. `activate` also sees to it that a move keeps its way back.
- A KMS that does not answer: `activate` changes nothing and `tidy` keeps what it cannot compare. If the KMS is lost for
  good, state that with `-kms-lost` and the name of the set. `back` works without it, as before.
- **`artio-keyringd -migrate` stops at what is not the vault's in its database**, before it changes or runs anything. It
  compares the vault's tables with this release's own schema, and names what the vault's login made beside it: triggers,
  views, functions, tables, extensions, and an index or a column that would keep the keys of erased people. In the vault's
  own schema it names what any other login made. All that can run with the vault's rights, and outlives an install and a new
  password. The message says how to look at each thing, how it goes, and where it can live instead.
- **A primary that lost its place to its standby and comes back stays able to follow the new one.** `artio-keyringd` wrote at
  each start where its index file lies, and `clean` that a run was there, also without a standby. One such commit puts the
  old primary ahead of the new one, and then it has to be made anew. A vault that has had a standby writes nothing any more
  that nobody asked for while none is in sync. The daemon says so in its log. `clean` says why it is pending and does not
  record that run, and `-build-index` refuses a file that the vault does not know of yet.
- **What `clean` advises does no harm in the middle of a repair.** It said to drop another database on the server, which after
  a restore can be the vault as it was before and the only good copy, and to drop a slot that a new standby may just be using.
  It says now what to be sure of first, also before a server is forgotten or an index file is deleted.
- The functions in the vault's database have a `search_path` of their own. Until now they took the caller's, in which something
  of the same name as a table of the vault or a function of Postgres could come first.

### Known
- Two requests are written in the vault's database also while no standby is in sync: a reveal under a grant, which is
  charged, and a load of people whom the vault knows with a dataset that is new for them. If somebody still asks an old
  primary for one of these after it came back, that is such a commit, and a grant's ceiling counts on both servers by
  itself. Keep an old primary from its callers until it follows the new one. Artio's installer cuts it off when it rejoins.

## v1.8.0

When a person is erased, their key can leave the files of the vault's hosts too, and not only its tables. A run of
`artio-keyringd clean` takes it out of Postgres's files and log and out of the index file, and from then on the vault says
since when that is so. It also keeps a record of the dumps, and says since when a key is in none of them. That is
said of files, and not of the free blocks of a disk. **Nothing calls `clean` by itself.** Artio's estate installer does
so each night in the platform release that brings this one, once the inventory names places for the dumps. Without
it, call it each night on both hosts (README, "Erased keys in Postgres's files").

A daemon needs less memory at its start, and a service need no longer be able to change what it only reads.

### Before you upgrade
With the installer of the Artio platform release that brings this version, an install does 1, 2 for the file that it makes
itself, and 4. The one of 1.0.0.105 does not do the last sentence of 4.
1. Run `artio-keyringd -migrate`: there are new tables.
2. Build each index file anew, or delete it with `-delete-index`. One from before that no daemon opens is known to
   nobody, and has the wrapped keys of people who were erased since.
3. Give the vault a Postgres server of its own. Another database on it keeps erasures waiting.
4. Where root gives the `key-set` commands, give the key directory to root and the service's group (README,
   "Whose the key directory is"). A credential file of Google's of the type `external_account` is root's then too.
5. Encrypt the disks of the vault's hosts. An overwrite does not reach what an SSD keeps aside (ADR 0005).

To go back to v1.7.1: every secret and login of mode 0440 has to be the service's own again, of mode 0400.

### Added
- **`artio-keyringd clean`: an erased key leaves Postgres's own files and log**, on both hosts of a
  vault, and the erasure's record says when that was proved (`erasure_event.live_store_gone_at`).
  Until now the wrapped key stayed there until something was written over it. ADR 0005 has how,
  README what it needs. `artio_keyring_erasures_waiting` and `..._oldest_seconds` say what waits for
  a run. A daemon with `-index` clears erased people from the file on disk at each run, also
  when `-build-index` put a new one there. The schema has new tables: run `-migrate`.
  It reads and writes the vault's tables as the login that owns them (`-owner-dsn-file`), and never as
  Postgres's superuser. It looks after one standby. **The server has to be the vault's alone:** another
  database, or somebody else's table, keeps erasures waiting, by name, until it is dropped.
  **At the upgrade build each index file anew, or delete it**: one that no daemon opens is known to
  nobody.
- **`vault_dump`**, the record of the dumps that Artio's installer makes, and since when a key is in none of
  them. The answer to `POST /v1/erase` says under `live_store` and `dumps` since when the key is gone, when a
  person is erased once more, and that there is no date where there is none. ADR 0002 has what holds
  after a restore.
- The vault knows every place that may keep a dump (`dump_target`), and takes no date while one of them has not
  answered. That nothing is left at a place that is gone is an operator's word (`dump_word`). The dates
  that relied on it name it, and so does the answer to an erasure (`dumps.operators_word`), which also has the
  ids that a date still waits for (`dumps.waits_for`). After the vault went back to an older state
  (`vault_database`) somebody has to say that there are no other places.
- `erasure_event.key_destroyed` says whether an erasure destroyed a key, one that had no `key_id` too.
- `clean` waits ten seconds for a lock, and then ends as pending and says who has it. On the standby's host
  it takes the settings for the log back when nobody is at work on the primary's any more.
- **A new index file no longer leaves the old one's keys on the disk.** `-build-index` overwrites the file that it
  replaces, and its own temporary files, before it removes them; while a daemon serves from the
  old one, that waits until it has ended. `clean` looks into all of them. `-delete-index` does it
  for the file itself. The evidence speaks of files, and not of the free blocks of a disk: ADR 0005 has
  what an overwrite does not do on an SSD. **Encrypt the disks of the vault's hosts.**
- **A daemon is no longer killed at its start for want of memory.** People who are not in the index file cost
  some 640 bytes of locked memory each, and 10 million of them were too much for a host with 8 GB. They
  cost half of that now, and the daemon holds as many as fit and asks the database for the others, which is
  slower. Whoever was erased, or linked since the file was built, needs no memory at a start. `/readyz`
  (`index_outside_percent`, `index_built_at`, a warning) and `artio_keyring_index_people` say how it stands.
- **`-build-index -when-it-pays`** can be called each night: it builds when a tenth of the people are not in the file or a tenth of its records are empty,
  and not while a clean-up is at work. A build reads the table in pieces, and holds no transaction
  open that a `VACUUM` or the clean-up would wait for.
- A secret or the login of a KMS can be root's file of mode 0440 with the service's group, in a directory of root's: the
  service reads it and cannot change it. Mode 0400 and the service's own goes on as before.

### Changed
- **`key-set` given by root, and `-match-hex-keks` and `-check-keks` with `-kek-set`, need a key directory that is root's,** with the service's group (directories 0750,
  files 0440), and says so where it is not. Artio's installer sees to it: `estate.sh install`. New sets get the same
  owner and rights. An account that has the directory itself gives the commands as before.
- `-index` and the settings of `clean` name the file itself, and no link to it.
- `artio-keyring export-keygen` writes new files only: an earlier key stays, or nobody could open its exports.
- `-build-index` is refused at a standby's database: that the file exists has to be written down. Build
  it with the primary's DSN; a daemon that serves the standby can use it.
- A load with a retention class leaves a retained copy as it is when it has the person's present key,
  and only moves its expiry. It used to make it anew each time.

### Fixed
- A KMS whose empty answer came just as the time was up was called broken instead of unavailable, and was
  not asked again.
- `-migrate` beside a daemon that serves could end a request of somebody new with an error (500, "deadlock detected"
  in Postgres's log). Nothing was lost, and the request could be made again. It waits for whoever is at work now, for a minute and a
  half at most: beside a long read, such as a `pg_dump`, it ends with an error and changes nothing. Run it again then.
- A move to a third KMS while the previous one is not retired is refused with what helps: `request-retire`, and then `retire`.

## v1.7.1

### Fixed
- **After a rotation that left a damaged key behind, the vault did not start any more.** v1.7.0 leaves a
  key that does not open where it is and moves all others. At the next start only such keys were under
  the old version, none opened, and the start was refused as with a wrong KEK. It goes through now
  when a rotation is on record that tried every row, and no more are left than it left; the log
  names the KEK version and `/readyz` has a warning. **What to do about it:** the vault's log of the
  rotation names the people. Erase them, or purge the retained copy, or bring back that row from a
  backup; then the old KEK can go. A wrong KEK is refused as before: the one in use always, and a
  prior one unless a rotation explains it.
  Two limits, as the record of a rotation does not name the kind of KEK: where a version was rotated
  away from more than once, the largest number that one of those left counts; and up to v1.7.0
  a caller of the API could stop a rotation early with `max` and leave a record that looks whole.
- **`max` in `POST /v1/rotate` makes no difference any more.** Each call looks at up to 20,000 rows. A caller
  with a smaller one gets more done by a call, with the same answer: `rewrapped`, `remaining`, and a
  `place` while there is more. It takes about seven seconds, so allow for that.
- **A start could take minutes in a rotation or after it,** and `/readyz` said 503 for as long. It read
  every index entry of the rows that had moved, until a `VACUUM` had removed them, which a long
  transaction such as a `pg_dump` prevents. With 3 million people that took 24 s, and 6 s once they were in
  memory; now some milliseconds, and never more than two seconds for each question. **On v1.7.0,** let no long transaction run during a rotation, and run
  `VACUUM subject` after it, before you restart the vault.
- What a start cannot find out about the KEKs in two seconds, it finds out beside its work, and then
  says it. Until then it is in the log, under `warnings` of `/readyz`, and in
  `artio_keyring_kek_questions_open`. A prior KEK that turns out to be wrong is an error in the log and counts
  in `artio_keyring_wrong_kek_versions`.
- `-check-keks` ended with 0 when a KEK had not been tried on the rows in time. It takes up to
  15 minutes for each question now, and ends with 4 when it still does not know.
- The line with which the vault says that it listens has the version of the KEK in use, also with a
  key set.

## v1.7.0

### Fixed
- **Postgres's statistics held whole wrapped keys, those of erased people too.** Every `ANALYZE`,
  which autovacuum runs by itself, copied about a hundred of `subject.dek_ct` and of
  `retained_copy.dek_ct` into `pg_statistic`. `-migrate` clears them and turns these statistics
  off; the vault can serve meanwhile, and no superuser is needed. On PostgreSQL 17 and before
  it builds `subject_rotation_idx` anew, beside the vault's work. If you took a dump with
  PostgreSQL 18's `pg_dump --statistics`, it has them as well.
- **`rotate` said that a KEK could be retired while retained copies were under it.** It moved and
  counted the subjects' keys, which are under the operational KEK, and never looked at the copies
  retained past an erasure, which are under the restricted one. Whoever destroyed both old KEKs
  on that word could open no retained copy again. **If you rotated both KEKs with an earlier
  release, keep every version of the restricted one until `artio-keyring rotation` shows no
  retained copy under it.** `rotate` and `rotation` now speak of each KEK by itself, and
  `rotate -kind restricted` moves the copies, with an approval of its own.
- One key that did not open ended its batch of a rotation, and every later run met it again, with
  the answer of a refused approval. It is left, counted and named in the daemon's log; the others
  move, and the answer is 422. A call ends after 20,000 rows, moved or not, and gives a `place`
  for the next one, so that many of them keep no other row from being reached.
- `rotate -from` a version that the vault does not hold is refused as that.
- The health answer's `retirable_kek_versions` names no version under which there is a retained
  copy. `retirable_restricted_kek_versions` is new.
- A vault that lacks a KEK which rows are under says so at every start, in its health answer and
  as a metric, and `-check-keks` ends with an error. Until now only a KEK newer than the current
  one was missed. `-match-hex-keks` ends with 3 when what is here matches and rows need a KEK
  that is not: keep the hex files then.
- A link made while a vault process was not listening for it was not noticed: a
  dropped connection, or a read-only vault, which hears no notification. New
  data for that identifier went on under its own key instead of its master's.
  Each sweep for erasures now looks for links too.
- A vault whose primary was brought back from an older image went on minting. PostgreSQL
  confirms a commit once the standby has flushed that far, and a standby with newer rows
  had, so it confirmed keys, erasures, links and holds that it never applies. A
  synchronous standby now counts once it has replayed something written after it connected,
  and not at all if it is ahead. Without one these writes are refused as they
  are without a standby (503, retryable), and the reason names the cause.

### Added
- KEKs can be kept in a KMS: HashiCorp Vault Transit, Ranger KMS (with Kerberos) or AWS
  KMS. The vault then runs on a key set, `-kek-set`, a directory of ciphertext that needs
  a key in the KMS to open, once per KEK at start, so its files and a copy of the table
  no longer decrypt anything offline. Each wrapped KEK is bound to its vault, kind and
  version. The daemon refuses to start on any other, when the KMS refuses or cannot be
  reached, and when a KEK opens none of a sample of the rows recorded under its version (a
  version it cannot sample within two seconds is logged as `NOT CHECKED`). A KMS
  that does not answer is tried for up to 45 seconds. The token of an AppRole or
  Kubernetes login is revoked once the KEKs are open. Each use of a KMS key is
  one `"msg":"key custody"` log line with the KMS's own request id where it
  returned one. The KEK is still in the daemon's memory while it runs
  ([ADR 0003](docs/adr/0003-keks-are-wrapped-by-a-kms.md)).
- `artio-keyringd key-set` makes a set of the KEKs a vault has, with no row re-encrypted,
  adds and removes KEKs in a rotation, renews the vault's identity, and wraps the KEKs
  again after the KMS key has rolled over.
- **A vault moves from one KMS to another** with `key-set switch`, and back with
  `key-set back`, which needs the previous KMS alone. A move, and giving up the previous
  KMS, needs a signature by the approver of the KMS it leaves, whose key is on no vault
  host. While the previous KMS is kept a new KEK is wrapped under both, or not made
  ([ADR 0004](docs/adr/0004-a-vault-moves-between-kmss-with-approval.md)).
- Module `kms/set` serves a vault whose database keeps a record of its key versions, as
  Artio Custody's does: a number is never used for a second key, and the database is asked
  again when a prepared set is put in use. A start
  follows the link to the set in use once, so a change in between cannot give it half of
  each. For the Keyring's own command one
  thing is new: no move to another KMS before `key-set forgotten` has recorded that the hex
  files are destroyed.
- Two more KMSs, `gcp-kms` and `azure-keyvault`: the KEKs in Google Cloud KMS, or in
  Azure Key Vault or Managed HSM, with the platform's own identity, workload
  identity federation, or a credential file. The settings and the exact rights of
  each identity are in [docs/cloud-kms.md](docs/cloud-kms.md). Google Cloud KMS,
  Azure Key Vault and AWS KMS are tested against simulated servers and not yet
  against the real services. `make live-kms` is the check to run against those.
- `key-set` warns about an AWS KMS key that is not enabled, is scheduled for
  deletion, is of the wrong type, or has imported key material.
- `SIGHUP` makes `artio-keyringd` read its DSN file again and move to the
  database it names, once that one shows this vault's id and, for a primary, is
  promoted. A failover then needs no restart, and so nothing that holds the KEKs.
- `artio-keyringd -match-hex-keks` opens every KEK in a set and compares each with the
  hex file it came from, version by version. Its
  exit status is what the hex files may be destroyed on.
- `artio-keyringd -check-keks` opens every KEK a vault is configured with, checks them
  against rows and exits: whether a start now would have its keys.
- Module `artio-keyring/kms`: what fetches a data key from a KMS, one provider
  for each, apart from what uses it, and a conformance suite for providers.

The default is unchanged: hex KEKs in owner-only files.

### Changed
- A vault on hex KEK files makes the same checks at start: it refuses to serve
  when a KEK opens none of a sample of the rows recorded under its version, or
  when a row is recorded under a version above `-kek-version`.

- AWS KMS: an answer that names another key than the one asked for is refused; a
  408 is tried again; and a pod with IAM roles for service accounts is refused at
  start, where it would have used the node's role.
  `AWS_ENDPOINT_URL_KMS` has to be a name AWS gives an endpoint of KMS, and the
  container credential agent has to be on the machine. Keys of the AWS European Sovereign
  Cloud (`aws-eusc`) are taken.

## v1.6.6

### Fixed
- `artio-keyring` could not reach a vault that requires client certificates
  (`-client-ca`), which is how the estate installer runs it: there was no way
  to give it one, so status, erase, link and rotate all ended in `certificate
  required`. It reads `ARTIO_KEYRING_CLIENT_CERT` and
  `ARTIO_KEYRING_CLIENT_KEY`, and `ARTIO_KEYRING_CA` for the CA to verify the
  vault with, the names artio-extract uses. With none set nothing changes.

## v1.6.5

### Fixed
- A linked person could not be read back. `/v1/decrypt`, `/v1/reveal/decrypt`
  and `/v1/reveal/export` answered 500 for an identifier that had a key before
  its link, for values written before and after it, 404 for one linked before it
  had a key, and 400 when the master was named for a value written before the
  link. No key was lost. Every value now opens by every name of the person,
  under the key whose id it carries. An erased person is 410 by every name; a
  subject nobody knows is 404; another person's value is 400, as before.
- `/v1/investigate` answered 500 for a copy retained before a link, and could
  name the wrong key in `key_id`. It opens the copy, and names the key it is of.
- A retention hold on a linked person replaced the retained copy of an
  identifier's own key with the master's, so after an erasure what was written
  before the link was beyond the reach the hold exists to keep. Each identifier
  now keeps a copy of its own key where it has one.
- An erasure could miss one of a person's identifiers and still issue its
  attestation, because the identifier had fallen out of the person's group. A
  load wrote back the canonical identity it had read, undoing a link made in
  between. A load no longer writes `canonical_id`.
- Three links could leave the same gap, the first with no race at all: linking
  to a master that had itself been linked to another; two links at once; and a
  link overtaken by an erasure of its master. A link now locks both groups,
  reads them under the lock, and points them at what the master resolves to.
- An erasure follows canonical pointers both ways, so it covers the whole person
  even where an earlier release left the group in pieces. An erasure that waited
  for a link answered "unknown subject"; it now covers the group as the link
  left it.
- Mints lock rows in subject order, as links, erasures and reveals do. Two mints
  of the same new subjects, or a mint and a link, could deadlock.

### Upgrade
- **Check a vault that has links.** `deploy/identity/check.sql` lists identifiers
  left outside their group and changes nothing; no rows means the vault is
  sound. `deploy/identity/repair.sql` puts the groups back together and prints
  the people whose erasure was incomplete, to be erased again. Upgrade every
  vault process first: an older one can still undo a link.
- **Retention holds on linked people.** Rerun a load that names the class for a
  live person to retain the copies this release keeps. For someone v1.6.4 or
  earlier erased under a hold, after a link, the copy of their pre-link key may
  already have been replaced; it cannot be recovered.

### Fixed: replication gate
- An erasure was not gated on synchronous replication, as a mint is. Losing the
  primary just after an erasure committed without a standby could promote a
  database that still held the key, after the attestation was issued. An
  erasure now runs the gate inside its own transaction, before anything is
  destroyed, and is refused unless its commit will wait for a synchronous
  standby. The gate reads the session's own `synchronous_commit`.
- The same gap in `POST /v1/purge` (a retained copy could return) and in KEK
  rotation (a lost re-wrap leaves rows only the old KEK opens, after coverage
  said it could be retired). Each rotation batch is gated.
- The same gap in identity links (a later erasure would miss a key and still
  attest), in retention holds (a key could be destroyed inside its obligation)
  and in investigation records (a key read with no record of it). An
  investigation without a synchronous standby is refused before the key is
  opened.
- A key minted under a skip while the replication status could not be read was
  not marked `minted_unreplicated`. It is now.
- A mint refused because a time-boxed skip had lapsed answered 500. It is the
  replication refusal, a 503 with `retry-after`.

### Changed
- `/v1/erase`, `/v1/purge`, `/v1/rotate`, `/v1/link`, `/v1/investigate`, and
  `/v1/encrypt` with a `retention_class`, answer **503** with `retry-after` when
  no synchronous standby is in sync. Nothing was changed, attested or read; the
  same request succeeds once one is. The CLI prints the
  reason, says it is temporary, and writes no evidence file.
- **Upgrade impact:** a vault with no synchronous standby can no longer erase,
  purge, rotate, link, investigate or run a load that names a retention class,
  except inside a `-skip-replication-gate` window, whose terms are unchanged.
  During a standby outage such a load stops even if every subject is known;
  loads without a class go on as before. Attach a synchronous standby before
  upgrading.
- The erase and investigate responses have a `replication` object: `confirmed_on_standby` is
  false, with a note, only under a skip, when no standby was in sync or the
  status could not be read.
- `artio_keyring_refusals_total` has the reason `replication`.

### Tests
- `TestGatedWrites*`, `TestErasureFollowsTheSameSkip`,
  `TestAnUnreadableStatusIsNeverConfirmed` and
  `TestTheLoadPathChecksReplicationAtMostOnce` on a single node, and
  `TestDR*` (`make dr-up test-dr`, now a CI job) against a real standby: in
  sync, asynchronous, stopped and back, with a lowered `synchronous_commit`,
  and with many callers on a small pool.

## v1.6.4

### Fixed
- Iteration-18 low "refund span lock-in" (pentest round 5 residual "refund
  span lock-in/forfeiture"): a refund was lost when its grant's window
  lengthened between the charge and the refund, because it looked for the
  charged slot at the window's new slot length. A charge's `Outcome` now
  names the slot's length (`SlotLen`) as well as its index, `reveal.Spend`
  keeps both, and a `Refund` credits exactly that slot, whatever the window
  is now. It credits nothing once that slot has left the window, never takes
  a count below zero, and a spend is never refunded more than it charged.
  `revealstate.ValidRefund` and `reveal.ValidRefund` refuse a refund that
  names no slot. Tests: `TestRefundSurvivesALengthenedWindow`
  (`keyvault/reveal`), `TestStatesAgree/a_refund_survives_a_lengthened_window`
  and `TestStatesAgree/a_refund_of_a_slot_gone_from_the_window_credits_nothing`
  (`keyvault/revealstate`, against Postgres and `MemoryState`).
- Pentest round 5 residual "window_us overflow wrap held to span": a grant's
  `window` is at most `reveal.MaxWindow`, a year and a day (8784h). A longer
  one is refused when the policy loads, and by every `State` (`Charge`,
  `Refund`, `Used`), with the named error `ErrWindowTooLong`
  (`keyvault/reveal` and `keyvault/revealstate`). Artio Keyring takes no
  window over HTTP; Artio Custody v1.6.4 bounds vaultsvc's `window_us` the
  same way. Tests: `TestPolicyRefusesAnOverlongWindow` (`keyvault/reveal`),
  `TestOverlongWindowIsNamed` and `TestStatesAgree/an_overlong_window_is_refused`
  (`keyvault/revealstate`).
- Pentest round 5 residual "PG vs MemoryState divergence (memory stricter)":
  `MemoryState` recorded a longer window from a charge it refused, and the
  Postgres store rolled that back, so while a grant sat at its ceiling under
  a longer window a replica still configured with the shorter one went on
  charging it. The Postgres store now records the longer window on a refused
  charge too (the stricter of the two). It also checks the ceilings in
  `MemoryState`'s order (the window's, then the rate, then the run) instead
  of refusing some charges before reading the window, so both answer a
  request refused by more than one ceiling with the same reason, and the
  rate bucket and run count are charged in a savepoint so a run refusal
  leaves the bucket. Test: `TestStatesAgree` (`keyvault/revealstate`), one
  table of sequences run against Postgres and `MemoryState` alike.
- Iteration-18 low "`Store.SetClock` exported test hook": the hook that
  stands a test clock in for the database's is gone from
  `keyvault/revealstate`'s exported API; it is defined in `export_test.go`,
  so no build of a vault can reach it. `keyvault/api`'s sliding-window test
  now runs on the database's clock in real time. No behaviour change.
- The same changes are in Artio Custody v1.6.4.
- No schema change. `keyvault` still requires core v1.6.3; core is unchanged
  and is tagged with the release. The release tags `core/v1.6.4` and
  `keyvault/v1.6.4`.

## v1.6.3

### Security
- Pentest R4-2 (low): a reveal charge's time no longer decides its grant's
  window. The window, the rate bucket and the run counts are kept on the
  vault database's clock (`clock_timestamp()`, read once the grant's lock is
  held), and the charge's `Now` is not used. A charge stamped two hours
  ahead had pruned the live window (181 values against a `max_rows` of 100),
  and a replica with a skewed clock wiped its grants' usage; now neither can
  prune a value still inside the real window, charge a slot the real window
  does not count, or make a charge age out early.
  `keyvault/reveal.MemoryState` likewise keeps its window on its own clock.
  Tests: `TestFutureNowCannotPruneTheWindow` (`keyvault/revealstate`,
  against Postgres; `keyvault/reveal`, no database).
- Pentest R4-3 (low): changing a grant's `window` no longer prunes or resets
  its ceiling. A grant's window only lengthens: its first charge records the
  slot length (new table `reveal_grant_span`), a longer window lengthens it
  and enforcement at once, a shorter one is held to the longer, and every
  slot that overlaps the window is counted whatever its length, so replicas
  with mixed configuration charging in turn can no longer reset what a grant
  has used. To shorten a grant's window, give it a new grant id. Tests:
  `TestWindowChangeCannotResetTheCeiling` (`keyvault/revealstate`, against
  Postgres; `keyvault/reveal`, no database).
- The same two changes are in Artio Custody v1.6.3.
- `keyvault` requires core v1.6.3, whose schema carries `reveal_grant_span`.
  The release tags `core/v1.6.3` and `keyvault/v1.6.3`.

## v1.6.2

### Fixed
- A reveal or export whose client went away mid-request left its grant
  charged: the refund ran on the request's context, so a cancelled caller
  cancelled the refund too (artio-keyringd logged `reveal refund failed; the
  grant stays charged ... context canceled`). A refund now runs on its own
  context, detached from the request's cancellation and bounded by
  `reveal.RefundTimeout` (10 s), in `keyvault/reveal` and
  `keyvault/revealstate` (the same change is in Artio Custody v1.6.2). The
  release tags `keyvault/v1.6.2`.

## v1.6.1

### Security
- `keyvault` requires artio-obs v1.3.1: a customer telemetry endpoint (the
  Pushgateway, the OTLP collector) is named in an error or log line by its
  origin only, never its user info, path or query, any of which can carry a
  credential. The release tags `keyvault/v1.6.1`.

## v1.6.0

- Proxies (security): an always-direct destination written in a form the
  URL parser does not read as an address was proxied. `2852039166`,
  `0xa9fea9fe`, `0251.0376.0251.0376` and `169.254.43518` (inet_aton's forms
  of 169.254.169.254) and `64:ff9b::a9fe:a9fe` (its NAT64 form) are an address
  to a resolver that reads the host as inet_aton does, so a metadata or
  loopback request in those forms could hand its token to the proxy. `client/internal/netproxy` and `custodian/internal/netproxy`
  now reads a host of one to four numeric parts as inet_aton does and an
  address in `64:ff9b::/96` as the IPv4 address it embeds, for always-direct
  only (artio-ingest's docs/PROXY.md), and passes the 24 new cases of the
  shared vectors (153 in all).
- The README says what `ci/check.sh` needs from the network, and how to run
  it air-gapped.

### Security
- Keyring follows the estate's outbound proxy rule (artio-ingest
  `docs/PROXY.md`), as Custody does: the Go client's own transport and the
  `artio-keyring` custodian command used Go's default proxy handling, with
  no host-local exemptions, no warning and nothing recorded. Both now use
  `internal/netproxy` (one package, carried identically by the client and
  custodian modules and tested against `testdata/proxy-conformance.json`, a
  copy of artio-ingest's vectors that `ci/check.sh` diff-checks against
  artio-ingest's main): `HTTPS_PROXY`/`NO_PROXY` honoured with TLS end to
  end and verified against the vault, never the proxy; loopback,
  link-local and cloud metadata and the in-cluster Kubernetes API always
  direct; a malformed proxy variable or `NO_PROXY` entry refused (by
  `client.New`, and by the command before any connection) naming the
  variable and not echoing the value; a proxy in use logged once as a
  structured warning with credentials redacted; and every custodian
  evidence file records `proxy` (redacted, or `null`). A caller-supplied
  `Options.HTTPClient` keeps its own proxy handling.
- Reveal grant ceilings hold in aggregate (`keyvault/reveal`,
  `keyvault/revealstate`; the same change is in Artio Custody):
  - `bulk_above` is the grant's per window as well as the run's: splitting
    a reveal across runs or tokens no longer takes more than `bulk_above`
    values out of `/v1/reveal/decrypt` in the clear; the rest leave
    through the sealed export.
  - A grant without two approvers may export at most `bulk_above` values
    per window in all: exports at or under the threshold, repeated, are
    refused `approval` once they add up past it.
  - A reveal or export that reveals nothing (an erased or unknown subject,
    a value that does not open, a vault failure) is refunded atomically,
    so bogus input no longer spends a grant's volume; values that failed
    because of the request count toward a new `max_failed_rows` per window
    (default `max_rows_per_request`), past which the grant is refused
    `failures`.
  - The volume window slides (64 slots per window) instead of resetting,
    so a grant can no longer take twice its `max_rows` across a window
    boundary.
  - The counters are `reveal_grant_slot` (replacing
    `reveal_grant_window`), charged under a per-grant transaction lock. A
    charge with a ceiling of zero is refused, never read as "no ceiling".
- An erasure waits for reveals in flight on its subject: a reveal or
  export holds its subjects' rows (`FOR SHARE`) until it has answered, and
  the erasure's group lock (`FOR UPDATE`, now in subject order) waits for
  it, so no value is revealed after its subject's `erased_at`.
- A sealed export's manifest and audit line name the recipient by its
  key's fingerprint (`sha256:...`); `recipient_name` is an optional label,
  logged as `recipient_label`, and decides nothing.
- Reveal caller strings are bounded: `column` up to 256 bytes, `query_id`
  and `recipient_name` up to 128, printable text only (400 `malformed`
  otherwise), and every string on a `reveal` audit line is capped.
- Every request body is bounded: `/v1/encrypt` and `/v1/decrypt` at
  64 MiB, as the reveal routes are, and `/v1/link`, `/v1/erase`,
  `/v1/rotate`, `/v1/investigate` and `/v1/purge` at 1 MiB; past it the
  answer is 413.

### Changed
- Every module at its release: `custodian` and `keyvault` require
  `artio-keyring/core` v1.6.0 (tagged with `client/v1.6.0` at the proxy and
  reveal-ceiling changes), and `keyvault` requires artio-obs v1.3.0 and
  artio-secrets v1.6.0 (the estate's proxy rule in the exporters, strict
  endpoints). The release tags `core/`, `client/`, `keyvault/` and
  `custodian/` at v1.6.0.

## v1.5.1

### Fixed
- `keyvault` and `custodian` now require `artio-keyring/core` v1.5.0, the
  version whose packages (`core/sealed`, `core/link`) they import. They
  required core v1.3.0 and built only inside the repository's `go.work`, so
  `go install …/keyvault/cmd/artio-keyringd@…` and any build with
  `GOWORK=off` failed. Both modules are now tagged (`keyvault/v1.5.1`,
  `custodian/v1.5.1`) alongside the release, so the binaries install by
  version:
  `go install github.com/xogtatech/artio-keyring/keyvault/cmd/artio-keyringd@v1.5.1`.

## v1.5.0

### Security
- The Go client refuses an `Options.HTTPClient` whose `*http.Transport` sets
  `InsecureSkipVerify` (`ErrSkipVerify`): `client.New` already refused plain
  http to a non-loopback host, loopback http without the opt-in, and
  credentials in the URL, and follows no redirect, but a caller-supplied
  client could switch verification off. Tested with https and loopback
  endpoints.
- Reveal grant counters are persisted and shared. Each grant's volume window
  and rate bucket, and each run's count, were kept in the process: a restart
  reset them and every replica granted the full ceiling again. They are now
  rows in the vault's Postgres (`reveal_grant_window`, `reveal_grant_rate`,
  `reveal_run_count`, added to the schema; `artio-keyringd` refuses to start
  with a reveal policy on a schema without them). Each increment checks its
  ceiling in the statement that makes it and a request's increments commit
  together, so racing replicas cannot both take the last of a ceiling and a
  refused request charges nothing; unreachable counters refuse with 503
  `state`. Tests against Postgres: a restart keeps the counts, two instances
  share one ceiling under concurrency, and the bulk boundary holds across
  instances.
- Parity with Artio Custody on the reveal path. `bulk_above` (default 10,000)
  now applies to `/v1/reveal/decrypt` per run (403 `bulk`). A new
  `POST /v1/reveal/export` writes values in bulk as an HPKE-sealed
  (MLKEM768-X25519) artifact in Custody's export format (`core/sealed`, a copy
  of Custody's `core/envelope`), with approvals from the grant above
  `bulk_above`. A grant's optional `rate_per_second`/`burst` is applied (429)
  and tested; Keyring still does not require one.
- An export's recipient is bound to its grant: the grant names its keys in
  `recipients` (hex key or `sha256:` fingerprint), and an export to any other
  key is refused 403 `recipient` before anything is charged or opened.
  `artio-keyring export-keygen` and `export-open` make a recipient key pair
  and open an export without touching a vault.
- Links are https only. `ARTIO_KEYRING_URI` (the CLI) and the Go client's
  `Endpoint` refuse plain http, except to a loopback address under
  `-allow-loopback-http` / `Options.AllowLoopbackHTTP` /
  `ARTIO_ALLOW_LOOPBACK_HTTP=1`, warned about. The CLI no longer follows
  redirects. A consumer whose tests use an httptest server must set the
  opt-in.
- Strict config: a rotation authorization is decoded strictly by the CLI and
  by `POST /v1/rotate`, so a misspelt key is refused, naming it. (The reveal
  policy was already strict.)

### Changed
- `artio-keyringd` moves to artio-obs v1.2.1 (with artio-secrets v1.5.0):
  an OTLP exporter header that carries a credential is read from
  `OTEL_EXPORTER_OTLP_HEADERS_FILE` under the strict-secrets rule, and the
  metrics textfile is written 0600.

### Fixed
- An index build no longer corrupts the dataset table when a dataset name is
  longer than 65,535 bytes. Each name is stored after a 16-bit length, which
  wrapped, so a reader parsed the rest of the name as further datasets.
  `shardidx.Writer.SetDatasets` now refuses such a name, and the index build
  leaves that dataset out of the sighting bitmap, as it does a 65th dataset:
  its sightings are answered from the delta and the database instead.
- Each static-analysis suppression now states what bounds the value or why
  the input is trusted on that specific line, replacing reasons shared across
  unrelated lines.
- An index file whose header claims more entries, or a keyed section larger,
  than the file holds is refused at open with an error. The bounds were
  computed by multiplying the counts read from the file, so a crafted count
  could wrap the sum past the truncation check and panic the reader building
  its sparse index (version 1 files, which carry no header checksum) or
  slicing the keyed section (a wrapped keyed-section offset). They are now
  checked by division against the file size. A fuzz target (`FuzzOpen`)
  covers `shardidx.Open`.
- Static-analysis findings that are not defects (gosec, Semgrep, Checkov,
  hadolint, ShellCheck) carry an inline suppression stating why, one per
  finding; `deploy/Dockerfile` records why the scratch image has no
  `HEALTHCHECK`.

## v1.4.0

### Added
- `-version` on `artio-keyringd` and `artio-keyring`, printing the version
  stamped into `main.version` at link time: in a platform drop, the full
  version such as `1.3.1.1.0.0.0-1`. An unstamped build says `dev`.
- Authorised reads: `POST /v1/reveal/decrypt`, routed when
  `artio-keyringd -reveal-policy` names a reveal policy. An engine presents a
  workload identity token (RS256, verified against the issuer's JWKS;
  audience `-reveal-audience`, default `artio-keyring`) instead of the API
  token and the restricted capability, and names a purpose, column and class;
  the values open only when a grant covers all of them within its
  per-request ceiling, its volume per window, its rate and its lifetime, and
  a bulk grant needs two approvers other than its principal. It resolves and
  never mints; an erased subject is 410 and an unknown one 404, with no
  values. Every request, allowed or refused, writes one `"msg":"reveal"`
  audit line with principal, purpose, column, class, grant, run and query ids
  and counts, never a subject or a value. The policy format is shared with
  Artio Custody's gateway (`keyvault/reveal`); the design is artio-ingest
  ADR 0004.
- `POST /v1/reveal/check`, routed beside `/v1/reveal/decrypt` when a reveal
  policy is loaded: under the same workload identity token,
  `{"purpose","column","class"}` is answered with the matching grant's id,
  principal, `not_after`, `max_rows`, `max_rows_per_request`, `remaining`
  (volume left in the current window) and `approvers` (distinct, not the
  principal). It matches as a reveal does and opens and charges nothing; a
  refusal is the same 401/403/400 with `reason` and the closest `grant`.
- Reveal audit lines carry `op` (`decrypt` or `check`). The shared policy
  format gains Custody's optional `bulk_above`, which Keyring accepts and
  does not apply.

## v1.3.1

### Fixed
- `deploy/testenv/up.sh` waited for Postgres over its local socket, which
  the official image's start-up server also answers; the next command could
  find no server. It now waits over TCP.

## v1.3.0

### Upgrade notes
- **Breaking default: secrets come from files.** `artio-keyringd` and the
  `artio-keyring` CLI now refuse a secret supplied as a plain environment
  variable (`ARTIO_KEYRING_KEK`, `ARTIO_KEYRING_KEK_RESTRICTED`, both `_PRIOR`
  forms, `ARTIO_KEYRING_API_TOKEN`, `ARTIO_KEYRING_RESTRICTED_CAPABILITY`,
  `ARTIO_KEYRING_DSN`). Move each to `NAME_FILE`, naming an owner-only file
  (mode 0400 or 0600). The startup error names the variable to move.
  One-line opt-out: `-allow-env-secrets` or `ARTIO_ALLOW_ENV_SECRETS=1`
  (each variable is then accepted and warned about once, as before).
- `-require-secret-files` and `ARTIO_REQUIRE_SECRET_FILES` keep working and
  now restate the default; set together with the opt-in, they win.
- Not covered: variables a library reads for itself, such as `PGPASSWORD`
  for the Postgres driver. Put the password in the DSN file instead.

### Added
- core/secretenv: `Strict`, `AllowEnvEnv` (`ARTIO_ALLOW_ENV_SECRETS`) and
  `AllowEnvFlag` (`allow-env-secrets`). An unrecognisable value of
  `ARTIO_ALLOW_ENV_SECRETS` is an error, as for `ARTIO_REQUIRE_SECRET_FILES`.

### Changed
- The refusal names the variable, its `NAME_FILE` form and the opt-in; the
  opted-in warning names the opt-in that let the variable through.
- deploy/testenv and the docs use `NAME_FILE` throughout and no longer pass
  `-require-secret-files`.
- Dependencies pinned to tagged versions: keyvault and custodian require
  core v1.3.0 (module tag `core/v1.3.0`) instead of a pseudo-version.

## v1.2.0

### Added
- Strict secret mode: `-require-secret-files` on `artio-keyringd` and on the
  `artio-keyring` CLI, or `ARTIO_REQUIRE_SECRET_FILES=1` in the environment.
  A secret supplied only as the plain variable `NAME` is then a startup error
  naming the variable and asking for `NAME_FILE`; the variable is still removed
  from the environment. Every KEK, credential and the DSN of `artio-keyringd`
  is covered, as are both credentials of the CLI. An unrecognisable value of
  `ARTIO_REQUIRE_SECRET_FILES` is an error rather than "off". Default stays
  lenient.
- core/secretenv: `LoadStrict`, `RequireFiles`, `EnvWarning`, `Warnings`,
  `ErrEnvRefused` and the `RequireFilesEnv` / `RequireFilesFlag` names, so other
  binaries (Artio Custody) honour the same switch.
- CI: govulncheck over every module; a reachable vulnerability with a fixed
  release fails the run.

### Changed
- A secret read from the plain variable rather than `NAME_FILE` is warned about
  once per variable per process, naming the variable and never the value. The
  `artio-keyring` CLI now warns too; `artio-keyringd` already warned, and now
  uses the same shared wording.
- `artio-keyring` takes `-require-secret-files` before the command
  (`artio-keyring -require-secret-files status ...`).
- keyvault and go.work: Go floor `go 1.26.0` with `toolchain go1.26.12`
  (was `go 1.26.11`).
- Dependencies pinned to tagged versions: artio-obs v1.1.1, and keyvault and
  custodian require core v1.2.0.

### Upgrade notes
- Nothing changes unless strict mode is turned on. Before turning it on, move
  every secret given as `NAME` to an owner-only file named by `NAME_FILE`.
