-- Applying this to a database that already has some of it is expected, which is
-- why every object here is created IF NOT EXISTS: a vault upgraded to a binary
-- carrying a new table gains it by starting, rather than by someone finding a
-- migration tool.
--
-- Functions and triggers are CREATE OR REPLACE rather than IF NOT EXISTS, so a
-- changed rule does take effect on an upgrade. That asymmetry is deliberate: a
-- trigger is logic and should follow the binary, where a table is data and must
-- not be silently redefined underneath it.
--
-- What this does NOT do is change a table that already exists. A column added
-- here will not appear in a database that already has the table, and nothing
-- will say so. Adding a table is safe; altering one needs a migration, and this
-- file is not one.
--
-- Artio Keyring: per-subject data encryption keys, and their destruction.
--
-- This schema is the opposite of Artio Custody's in the one way that matters. There,
-- a token-to-PAN mapping must never be lost: a PAN whose mapping is gone cannot
-- be recovered by backfill, because the mapping never existed anywhere else.
-- Here, a key must be destroyable on request and must stay destroyed, because
-- that destruction is what an erasure attestation asserts.
--
-- Two products, because one table cannot be under both rules. Every constraint
-- below exists to make the second rule structural rather than remembered.

CREATE TABLE IF NOT EXISTS subject (
    -- Namespaced: "<subject_type>:<identifier>", e.g. "mainframe:400". The
    -- namespace is not decoration. Without it, patient 7 and customer 7 share
    -- one key, and erasing either reports having erased both.
    subject_id   text        NOT NULL,

    -- The identity this subject resolves to. Its own id until MDM says
    -- otherwise, never null, so every join through this column is total and
    -- an unmerged subject needs no special case.
    canonical_id text        NOT NULL,

    -- The public name of the key. Survives a shred when a restricted copy
    -- does, because an investigation has to be able to name the key it is
    -- authorised to reach.
    key_id       text,

    -- The DEK, wrapped under the operational KEK. NULL once erased: this
    -- column holding nothing is what erasure means.
    dek_ct       bytea,
    dek_version  int,   -- NULL exactly when dek_ct is

    shredded_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),

    -- True when this key was minted while synchronous replication was not
    -- being enforced. Such a key may not have survived a failover, and every
    -- row encrypted under it would then be unreadable — so the fact travels
    -- with the key rather than living in whatever log was rotated away.
    minted_unreplicated boolean NOT NULL DEFAULT false,

    CONSTRAINT subject_pkey PRIMARY KEY (subject_id),

    -- An erased subject holds no operational key.
    --
    -- Stated here because the alternative is remembering to clear the key
    -- everywhere a shred is written, and the first implementation of this
    -- product did not: it tombstoned the identifiers that held keys and left
    -- the canonical unmarked, so the attestation said erased while the next
    -- load minted a fresh key.
    --
    -- The converse is deliberately NOT asserted. A live subject may hold no
    -- key of its own, and two ordinary cases do: an identifier that resolves
    -- to another identity and mints under it, and an MDM master that exists
    -- only because a link named it and has never appeared in a load. Requiring
    -- a key here would forbid exactly the shape the bug hid behind.
    CONSTRAINT subject_erased_holds_no_key
        CHECK (shredded_at IS NULL OR dek_ct IS NULL)
);

CREATE INDEX IF NOT EXISTS subject_canonical_idx ON subject (canonical_id);

-- The index a rotation reads by.
--
-- Without it the rotation degrades quadratically: its query asks for rows still
-- on the old version, and with no index Postgres walks the table in primary key
-- order filtering as it goes. Early batches are quick because almost everything
-- matches; late ones crawl because almost nothing does. Measured mid-rotation
-- on twelve million keys, one batch of 2,000 took 6.2 seconds and had skipped
-- 6,308,001 already-rotated rows to find them.
--
-- Two columns, not one, and that is the whole difference. On (dek_version)
-- alone Postgres still walked the primary key, because the query orders by
-- subject_id and the pkey satisfies that ordering for free; the partial index
-- would have needed a sort. Adding subject_id to the index lets one scan answer
-- both the predicate and the order. Measured on the same query: 6,228 ms
-- against 0.258 ms.
--
-- Partial, matching the rotation's predicate exactly, so it stays small: it
-- indexes only rows that still hold a key, and a finished rotation leaves every
-- entry pointing at the current version.
CREATE INDEX IF NOT EXISTS subject_rotation_idx
    ON subject (dek_version, subject_id)
 WHERE dek_ct IS NOT NULL AND shredded_at IS NULL;

-- The indexes the resolve index's load reads by.
--
-- Load keeps a built file for everything up to its watermark and reads only
-- what came after: subjects and sightings created since, and every tombstone.
-- Without an index each of those is a sequential scan of the whole table, which
-- at 259M subjects is minutes of startup spent finding a few thousand rows.
--
-- BRIN for the two time columns, because rows are appended in time order, so a
-- block range's min and max are tight and the index is a few hundred kilobytes
-- however large the table grows. A btree on created_at would be the size of the
-- table's keys and would add a write to every mint, which is the rate this
-- design is trying to raise. The shredded index is partial and btree: it
-- holds only erased rows, so it is small and costs nothing to a mint.
CREATE INDEX IF NOT EXISTS subject_created_brin
    ON subject USING brin (created_at);
CREATE INDEX IF NOT EXISTS subject_shredded_idx
    ON subject (shredded_at) WHERE shredded_at IS NOT NULL;

-- Erasure is not reversible, and the database is where that is enforced.
--
-- Every re-mint path, present and future, has to pass through an UPDATE that
-- clears shredded_at, and this refuses it. A bug in the service becomes an
-- error instead of a person's data quietly becoming readable again.
CREATE OR REPLACE FUNCTION subject_no_resurrection() RETURNS trigger AS $$
BEGIN
    IF OLD.shredded_at IS NOT NULL AND NEW.shredded_at IS NULL THEN
        RAISE EXCEPTION
            'subject % was erased at %; erasure is not reversible',
            OLD.subject_id, OLD.shredded_at
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.shredded_at IS NOT NULL AND NEW.dek_ct IS NOT NULL THEN
        RAISE EXCEPTION
            'subject % was erased at %; it cannot be issued another key',
            OLD.subject_id, OLD.shredded_at
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER subject_no_resurrection_trg
    BEFORE UPDATE ON subject
    FOR EACH ROW EXECUTE FUNCTION subject_no_resurrection();

-- No foreign keys anywhere, deliberately, and this is where Artio Keyring follows
-- Artio Custody rather than ordinary application-schema habit.
--
-- Postgres implements a foreign key as a per-row after-trigger: every inserted
-- row runs its own SELECT ... FOR KEY SHARE against the parent. Measured here
-- on 8192 rows against a twelve-million-row parent, that is 97us per row
-- against 5.9us for the same lookups done set-based in one statement — 13x the
-- wall clock, for only 31% more WAL. The constraint reads as declarative and
-- executes as a cursor, which is what makes it easy to put on a hot path
-- without noticing.
--
-- Artio Custody carries none for the same reason at its own scale, and gets its
-- integrity from a global uniqueness backstop plus writing both sides of a
-- relationship in one transaction. Artio Keyring does the same:
--
--   * every row below is written in the same transaction as the subject row it
--     refers to, so it cannot be written for a subject that does not exist;
--   * every read joins through subject, so a row orphaned by some future bug
--     is unreachable rather than merely invalid.
--
-- The integrity is therefore structural rather than declared. That is a weaker
-- guarantee against a careless future writer, and it is the trade Artio Custody made
-- knowingly at 500M rows.

-- The identity graph, as an audit trail rather than a cache.
--
-- MDM resolves two source-local identifiers to one person after both loads
-- have landed, which is the normal case and not an exception. Recording the
-- authority and reference is the point: a merge changes whose data an erasure
-- destroys, so someone has to be accountable for having asserted it.
CREATE TABLE IF NOT EXISTS identity_link (
    subject_id text        NOT NULL,
    master_id  text        NOT NULL,
    authority  text        NOT NULL,
    reference  text        NOT NULL,
    linked_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT identity_link_pkey PRIMARY KEY (subject_id, master_id, linked_at),
    CONSTRAINT identity_link_reference_present CHECK (btrim(reference) <> ''),
    CONSTRAINT identity_link_authority_present CHECK (btrim(authority) <> '')
);

-- A copy wrapped under the restricted KEK, retained past erasure because a
-- retention obligation outlives a deletion request.
--
-- Separate key, separate custodians, separate authorization. Operational
-- access is destroyed on erasure whether or not one of these exists; this is
-- reachable only under a named investigation authority.
CREATE TABLE IF NOT EXISTS retained_copy (
    subject_id  text        NOT NULL,
    dek_ct      bytea       NOT NULL,
    dek_version int         NOT NULL,
    class       text        NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT retained_copy_pkey PRIMARY KEY (subject_id)
);

CREATE INDEX IF NOT EXISTS retained_copy_expires_idx ON retained_copy (expires_at);

-- Which datasets hold ciphertext under this subject's key.
--
-- Observed from what the vault was asked for, not reconstructed later from
-- what someone believed the pipelines did. An erasure attestation names these,
-- so they have to be a record rather than a reconstruction.
CREATE TABLE IF NOT EXISTS dataset_sighting (
    subject_id text        NOT NULL,
    dataset    text        NOT NULL,
    first_seen timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT dataset_sighting_pkey PRIMARY KEY (subject_id, dataset)
);

-- See subject_created_brin: Load reads the sightings since the file's watermark.
CREATE INDEX IF NOT EXISTS dataset_sighting_first_seen_brin
    ON dataset_sighting USING brin (first_seen);

-- The attestation itself, kept because it is evidence.
--
-- Written in the same transaction that destroys the keys. An attestation that
-- can outlive its own erasure, or be written for one that did not commit, is
-- worse than none.
CREATE TABLE IF NOT EXISTS erasure_event (
    id           bigserial   PRIMARY KEY,
    subject_id   text        NOT NULL,
    canonical_id text        NOT NULL,
    reason       text        NOT NULL,
    identities   text[]      NOT NULL,
    datasets     text[]      NOT NULL,
    keys_destroyed text[]    NOT NULL,
    retained_until timestamptz,
    erased_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT erasure_event_reason_present CHECK (btrim(reason) <> '')
);

CREATE INDEX IF NOT EXISTS erasure_event_subject_idx ON erasure_event (canonical_id, erased_at);

-- Every read of a retained copy, recorded before the plaintext is returned.
--
-- The retained copy exists because a retention obligation outlived a deletion
-- request. Reading it is the one operation in this product that recovers data
-- a person asked to have erased, so it is the one that most needs a record
-- someone else can audit — written in the same transaction as the read, and
-- never conditional on the caller doing anything afterwards.
-- Every rotation that ran, and what authorised it.
--
-- The pull request is where the approval lives and it is immutable there, but
-- the vault must also record that it acted on one. Otherwise the estate can
-- show that a rotation was approved and cannot show that it happened, which is
-- the wrong half of the pair: an auditor asking "when did this key stop being
-- used" is asking about the act, not the permission.
--
-- One row per call rather than per rotation. A rotation of a large estate is
-- many bounded calls, and collapsing them would lose the only record of a
-- rotation that was started and abandoned half way.
CREATE TABLE IF NOT EXISTS rotation_event (
    id            bigserial   PRIMARY KEY,
    from_version  int         NOT NULL,
    to_version    int         NOT NULL,
    rewrapped     int         NOT NULL,
    remaining     int         NOT NULL,
    repository    text        NOT NULL,
    pull_request  int         NOT NULL,
    merge_commit  text        NOT NULL,
    requester     text        NOT NULL,
    approvers     text[]      NOT NULL,
    ran_at        timestamptz NOT NULL DEFAULT now(),

    -- A rotation that moved nothing is still worth recording, but one that
    -- claims to have moved keys between the same version twice is a bug.
    CONSTRAINT rotation_moves_between_versions CHECK (from_version <> to_version),
    CONSTRAINT rotation_authorisation_present  CHECK (btrim(merge_commit) <> '')
);

CREATE INDEX IF NOT EXISTS rotation_event_ran_idx ON rotation_event (ran_at DESC);

CREATE TABLE IF NOT EXISTS investigation_event (
    id           bigserial   PRIMARY KEY,
    subject_id   text        NOT NULL,
    canonical_id text        NOT NULL,
    key_id       text,
    authority    text        NOT NULL,
    reference    text        NOT NULL,
    class        text        NOT NULL,
    read_at      timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT investigation_authority_present CHECK (btrim(authority) <> ''),
    CONSTRAINT investigation_reference_present CHECK (btrim(reference) <> '')
);

CREATE INDEX IF NOT EXISTS investigation_event_subject_idx ON investigation_event (canonical_id, read_at);

-- Every purge of a retained copy, recorded for the same reason: it is the
-- moment the last copy of a person's key stops existing anywhere.
CREATE TABLE IF NOT EXISTS purge_event (
    id           bigserial   PRIMARY KEY,
    subject_id   text        NOT NULL,
    class        text        NOT NULL,
    expired_at   timestamptz NOT NULL,
    early        boolean     NOT NULL DEFAULT false,
    reason       text        NOT NULL,
    purged_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT purge_reason_present CHECK (btrim(reason) <> '')
);


-- One row, describing this vault rather than any subject in it.
--
-- has_ever_enforced is a ratchet, and the reason it exists is that
-- "temporarily" is how a safety gate gets left off. Once a vault has minted a
-- key while a synchronous standby was in sync, the estate contains keys that
-- would survive a failover; running the same vault without a standby after
-- that would quietly start producing keys that would not, mixed in with the
-- ones that would, indistinguishable to everyone downstream.
--
-- So the flag that skips the gate is accepted only until this becomes true,
-- and never again afterwards. It cannot be cleared: the trigger below refuses.
CREATE TABLE IF NOT EXISTS vault_state (
    only_row          boolean     PRIMARY KEY DEFAULT true CHECK (only_row),

    -- Which vault this is. Generated once, when the schema is applied.
    --
    -- The resolve index is held in memory and trusts itself over the database,
    -- which is the point of it. That leaves one way to be catastrophically
    -- wrong: if the database is replaced underneath a running process — dropped
    -- and recreated, restored from a backup, or a DSN repointed at a different
    -- instance — the index goes on answering from entries the new database has
    -- never seen. Keys are handed out, data is encrypted under them, and none
    -- of it is persisted anywhere. Nothing errors, and the ciphertext is
    -- unreadable for ever.
    --
    -- This happened during benchmarking: a stale process served ten million
    -- subjects from memory against a freshly recreated database, and the run
    -- reported success with zero rows written.
    --
    -- So the process records this at load and rechecks it. A vault that finds
    -- itself talking to a different database than the one it loaded from stops
    -- serving rather than guessing which is right.
    vault_id          uuid        NOT NULL DEFAULT gen_random_uuid(),
    has_ever_enforced boolean     NOT NULL DEFAULT false,
    first_enforced_at timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT vault_state_enforced_has_a_date
        CHECK (has_ever_enforced = (first_enforced_at IS NOT NULL))
);

-- ON CONFLICT DO NOTHING, and the reason matters more than the idempotency: a
-- re-applied schema must not mint a new vault_id. That identifier is what tells
-- a running process its database has been replaced underneath it, and reseeding
-- it on every upgrade would make an upgrade indistinguishable from a restore
-- from someone else's backup.
INSERT INTO vault_state (only_row) VALUES (true) ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION vault_state_ratchet() RETURNS trigger AS $$
BEGIN
    IF OLD.has_ever_enforced AND NOT NEW.has_ever_enforced THEN
        RAISE EXCEPTION
            'this vault has minted under synchronous replication since %; that cannot be un-said',
            OLD.first_enforced_at
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER vault_state_ratchet_trg
    BEFORE UPDATE ON vault_state
    FOR EACH ROW EXECUTE FUNCTION vault_state_ratchet();

-- Reveal grant counters (Artio's reveal policy). A grant's ceilings are only
-- ceilings if every replica, and the process after a restart, reads and
-- charges the same counters. No column holds a value, a subject or a token;
-- run_key is a SHA-256 of the identity's issuer and run. A grant's window is
-- kept in slots of slot_len microseconds and slides.
DROP TABLE IF EXISTS reveal_grant_window;
-- A grant's slot length: set by its first charge, only ever lengthened.
CREATE TABLE IF NOT EXISTS reveal_grant_span (
    grant_id text   PRIMARY KEY,
    slot_len bigint NOT NULL CHECK (slot_len > 0)
);
CREATE TABLE IF NOT EXISTS reveal_grant_slot (
    grant_id text   NOT NULL,
    slot_len bigint NOT NULL CHECK (slot_len > 0),
    slot     bigint NOT NULL,
    used     bigint NOT NULL DEFAULT 0 CHECK (used >= 0),
    clear    bigint NOT NULL DEFAULT 0 CHECK (clear >= 0),
    exported bigint NOT NULL DEFAULT 0 CHECK (exported >= 0),
    failed   bigint NOT NULL DEFAULT 0 CHECK (failed >= 0),
    PRIMARY KEY (grant_id, slot_len, slot)
);
CREATE TABLE IF NOT EXISTS reveal_grant_rate (
    grant_id text             PRIMARY KEY,
    tokens   double precision NOT NULL,
    last     timestamptz      NOT NULL
);
CREATE TABLE IF NOT EXISTS reveal_run_count (
    run_key text        PRIMARY KEY,
    n       bigint      NOT NULL CHECK (n >= 0),
    expires timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS reveal_run_count_expires_idx ON reveal_run_count (expires);

-- What is left of an erased key in Postgres's own files, and the runs that remove it
-- (ADR 0005; artio-keyringd clean).
--
-- A note says what to look for without saying anything of the key: one-way fingerprints of
-- five separate stretches of the wrapped key, 12 bytes each. It is written in the
-- transaction that drops the wrapped key, and deleted with the evidence that it is gone.
-- Separate, and not one for each place a stretch can begin: those would give the whole key
-- back, byte by byte, to whoever has a scrap of it.
CREATE TABLE IF NOT EXISTS erased_note (
    id          bigserial   PRIMARY KEY,
    kek         text        NOT NULL CHECK (kek IN ('operational', 'restricted')),
    kek_version int         NOT NULL,
    marks       bigint[]    NOT NULL,
    noted_at    timestamptz NOT NULL DEFAULT now(),
    erasure_id  bigint,     -- the erasure it is of; none for a purged or a replaced copy
    -- The first run that saw it, which each run writes at its start for all that are there. A
    -- run is about those and no others: numbers are given out before a commit, so one with a
    -- lower number can still come.
    run         bigint
);
CREATE INDEX IF NOT EXISTS erased_note_erasure_idx ON erased_note (erasure_id);

CREATE TABLE IF NOT EXISTS clean_run (
    id          bigserial   PRIMARY KEY,
    started_at  timestamptz NOT NULL DEFAULT now(),
    ended_at    timestamptz,
    system_id   text        NOT NULL,
    timeline    text        NOT NULL,
    outcome     text        CHECK (outcome IN ('clean', 'pending')),
    why         text        NOT NULL DEFAULT '',
    relied_on   jsonb       -- what an operator said (clean_word) that the evidence of this run needs
);

-- What the primary's host asks of the standbys' during a run, and what those answer.
CREATE TABLE IF NOT EXISTS clean_ask (
    run   bigint NOT NULL,
    step  int    NOT NULL,
    what  text   NOT NULL,
    arg   jsonb  NOT NULL DEFAULT '{}',
    after pg_lsn NOT NULL,
    PRIMARY KEY (run, step)
);
CREATE TABLE IF NOT EXISTS clean_answer (
    run         bigint      NOT NULL,
    step        int         NOT NULL,
    standby     text        NOT NULL, -- by its replication slot
    at          pg_lsn      NOT NULL,
    answer      jsonb       NOT NULL,
    answered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run, step, standby)
);

-- How far the free space of each table is known to be clean. A pass goes over every page that
-- changed since the last one, on every side, and may take several runs. What it began with is
-- in from_*, and becomes done_* when the last page is through.
CREATE TABLE IF NOT EXISTS clean_pass (
    of_table   text   PRIMARY KEY,
    -- The database, timeline, file and servers that all this is of. A dump brings the rest of
    -- it into another database, whose log begins lower: every page would look unchanged.
    origin     text   NOT NULL DEFAULT '',
    done_run   bigint NOT NULL DEFAULT 0,     -- erasures that this run saw, or an earlier one, are covered
    done_lsn   pg_lsn NOT NULL DEFAULT '0/0', -- a page not changed since is clean
    from_run   bigint,
    from_lsn   pg_lsn,
    from_xid   xid8,
    next_block bigint NOT NULL DEFAULT 0
);

-- Every place that has had a copy: a server's disk, whether it was a primary or a standby, or
-- a daemon's index file. One that has been seen has to answer in each run after it, until an
-- operator says that it is no more. The names are made once and kept in the place itself, so a
-- failover does not change them; a dump brings those of the servers that it was taken on.
CREATE TABLE IF NOT EXISTS clean_place (
    kind      text        NOT NULL CHECK (kind IN ('server', 'index')),
    name      text        NOT NULL,
    system_id text        NOT NULL,
    about     text        NOT NULL DEFAULT '', -- for whoever has to find it
    last_seen timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, name)
);

-- What an operator said, as no program can find it out: that a place is no more, or that a
-- replication slot feeds something that the evidence does not cover.
CREATE TABLE IF NOT EXISTS clean_word (
    id           bigserial   PRIMARY KEY,
    what         text        NOT NULL CHECK (what IN ('forgotten', 'elsewhere')),
    name         text        NOT NULL,
    about        text        NOT NULL DEFAULT '',
    system_id    text        NOT NULL,
    confirmed    boolean     NOT NULL DEFAULT false, -- of a slot: said twice, as a standby may be behind it
    said_by      text        NOT NULL,
    os_user      text        NOT NULL,
    said_at      timestamptz NOT NULL DEFAULT now(),
    withdrawn_by text,
    withdrawn_at timestamptz
);

-- The versions of each KEK that the vault holds, written by it at each start. While an older
-- one is held, a form of a key from before a rotation could still be opened. Of this database:
-- what a dump brings says nothing of the vault that it is read into.
CREATE TABLE IF NOT EXISTS vault_kek (
    kind      text        NOT NULL,
    version   int         NOT NULL,
    system_id text        NOT NULL,
    seen_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, version)
);

ALTER TABLE erasure_event ADD COLUMN IF NOT EXISTS noted boolean; -- that this erasure wrote its notes; one of an earlier release did not
ALTER TABLE erasure_event ADD COLUMN IF NOT EXISTS live_store_gone_at timestamptz;
ALTER TABLE erasure_event ADD COLUMN IF NOT EXISTS live_store_run bigint; -- the first run that saw it
ALTER TABLE erasure_event ADD COLUMN IF NOT EXISTS live_store_relied_on jsonb; -- as clean_run.relied_on, for this person's key
CREATE INDEX IF NOT EXISTS erasure_event_waiting_idx ON erasure_event (erased_at) WHERE live_store_gone_at IS NULL;

-- The only thing that a standby's host may do here. An answer counts for the run at work, of
-- this database and timeline, at the place asked for or later, and from the standby that it
-- says it is: the one that has that slot in use, from the address that this comes from.
--
-- It runs with the owner's rights. So it names each table with its schema, and looks for
-- everything else in pg_catalog alone: with the caller's temporary tables in its path, one of
-- the caller's own would be taken for the vault's. Made with the schema's name in it, which
-- only the statement itself can put there.
DO $do$ BEGIN EXECUTE format($make$
CREATE OR REPLACE FUNCTION %1$I.clean_answered(p_run bigint, p_step int, p_standby text, p_system text, p_timeline text, p_at pg_lsn, p_answer jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    r %1$I.clean_run;
    a %1$I.clean_ask;
BEGIN
    SELECT * INTO r FROM %1$I.clean_run WHERE id = p_run AND ended_at IS NULL AND id = (SELECT max(id) FROM %1$I.clean_run);
    IF NOT FOUND THEN RAISE EXCEPTION 'run %% is not the one at work', p_run USING ERRCODE = 'KR001'; END IF;
    IF r.system_id <> p_system OR r.timeline <> p_timeline THEN
        RAISE EXCEPTION 'run %% is of database %% on timeline %%, and the answer of %% on %%', p_run, r.system_id, r.timeline, p_system, p_timeline;
    END IF;
    SELECT * INTO a FROM %1$I.clean_ask WHERE run = p_run AND step = p_step;
    IF NOT FOUND THEN RAISE EXCEPTION 'run %% asked nothing in step %%', p_run, p_step; END IF;
    IF p_at < a.after THEN RAISE EXCEPTION 'the answer is of %%, and %% was asked for', p_at, a.after; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_replication_slots s JOIN pg_catalog.pg_stat_replication p ON p.pid = s.active_pid
                    WHERE s.slot_name = p_standby AND p.state = 'streaming' AND p.client_addr IS NOT DISTINCT FROM pg_catalog.inet_client_addr()) THEN
        RAISE EXCEPTION 'the answer does not come from the standby %%', p_standby;
    END IF;
    INSERT INTO %1$I.clean_answer (run, step, standby, at, answer) VALUES (p_run, p_step, p_standby, p_at, p_answer);
END $body$ $make$, current_schema()); END $do$;
REVOKE ALL ON FUNCTION clean_answered(bigint, int, text, text, text, pg_lsn, jsonb) FROM PUBLIC;
