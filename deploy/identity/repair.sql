-- Puts back together the groups check.sql reports.
--
--   psql "$DSN" -v ON_ERROR_STOP=1 -f deploy/identity/repair.sql
--
-- Run it against the primary, with a synchronous standby attached, once every
-- vault process runs a release that no longer breaks groups, and with no link
-- or erasure in progress. It is one transaction and can be run again.
--
-- It joins what canonical_id or identity_link already says is one person,
-- under the master named by the person's latest link. It issues and destroys
-- no key and records no new link. The identifiers it prints belong to people
-- whose erasure was incomplete: erase each one again with
--
--   artio-keyring erase -subject <subject_id> -reason "..."
--
-- which destroys what is left and issues a complete attestation.
BEGIN;
SET LOCAL synchronous_commit = on;

CREATE TEMP TABLE person ON COMMIT DROP AS
WITH RECURSIVE edge AS (
    SELECT subject_id AS a, canonical_id AS b FROM subject WHERE canonical_id <> subject_id
    UNION SELECT canonical_id, subject_id FROM subject WHERE canonical_id <> subject_id
    UNION SELECT subject_id, master_id FROM identity_link
    UNION SELECT master_id, subject_id FROM identity_link
), broken AS (
    SELECT l.subject_id
      FROM identity_link l
      JOIN subject s ON s.subject_id = l.subject_id
      JOIN subject m ON m.subject_id = l.master_id
     WHERE s.canonical_id <> m.canonical_id
    UNION
    SELECT s.subject_id
      FROM subject s LEFT JOIN subject c ON c.subject_id = s.canonical_id
     WHERE s.canonical_id <> s.subject_id
       AND c.canonical_id IS DISTINCT FROM s.canonical_id
    UNION
    SELECT s.subject_id
      FROM subject e JOIN subject s ON s.canonical_id IN (e.canonical_id, e.subject_id)
     WHERE e.shredded_at IS NOT NULL AND s.dek_ct IS NOT NULL
), reach(seed, id) AS (
    SELECT subject_id, subject_id FROM broken
    UNION
    SELECT r.seed, e.b FROM reach r JOIN edge e ON e.a = r.id
)
-- One label per person, whichever of its identifiers was found broken.
SELECT id, min(seed) AS label, NULL::text AS root FROM reach GROUP BY id;

UPDATE person p SET root = coalesce(
    (SELECT l.master_id FROM identity_link l JOIN person q ON q.id = l.master_id
      WHERE q.label = p.label ORDER BY l.linked_at DESC, l.master_id LIMIT 1),
    (SELECT min(q.id) FROM person q WHERE q.label = p.label));

-- In the order the vault locks rows in.
SELECT count(*) AS identifiers_examined
  FROM (SELECT 1 FROM subject WHERE subject_id IN (SELECT id FROM person)
         ORDER BY subject_id FOR UPDATE) locked;

INSERT INTO subject (subject_id, canonical_id)
SELECT DISTINCT root, root FROM person ON CONFLICT (subject_id) DO NOTHING;

UPDATE subject s SET canonical_id = p.root
  FROM person p WHERE p.id = s.subject_id AND s.canonical_id <> p.root;

-- Running vaults drop what they hold in memory for these groups.
SELECT count(pg_notify('artio_keyring_link', root)) AS groups_repaired
  FROM (SELECT DISTINCT root FROM person) r;

SELECT s.subject_id AS erase_again
  FROM subject s JOIN (SELECT DISTINCT root FROM person) r ON r.root = s.canonical_id
 GROUP BY s.canonical_id, s.subject_id
HAVING bool_or(s.dek_ct IS NOT NULL)
   AND EXISTS (SELECT 1 FROM subject e
                WHERE e.canonical_id = s.canonical_id AND e.shredded_at IS NOT NULL)
 ORDER BY 1;
COMMIT;
