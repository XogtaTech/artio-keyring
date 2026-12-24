-- Identities a release up to v1.6.4 may have left in pieces. Changes nothing.
--
--   psql "$DSN" -v ON_ERROR_STOP=1 -f deploy/identity/check.sql
--
-- No rows means the vault is sound. Every row is an identifier that its
-- person's erasure would have missed, or did:
--
--   not linked to its master   identity_link says two identifiers are one
--                              person and the subject rows put them in
--                              different groups
--   points past its canonical  canonical_id names an identifier that itself
--                              resolves elsewhere, or that has no row
--   key left by an erasure     the identifier holds a key and its canonical
--                              was erased
--
-- erased_in_part is true where some of the person was erased already: that
-- attestation did not cover this identifier. repair.sql puts the group back
-- together; erase the person again afterwards.
WITH RECURSIVE broken AS (
    SELECT l.subject_id, 'not linked to its master' AS problem
      FROM identity_link l
      JOIN subject s ON s.subject_id = l.subject_id
      JOIN subject m ON m.subject_id = l.master_id
     WHERE s.canonical_id <> m.canonical_id
    UNION
    SELECT s.subject_id, 'points past its canonical'
      FROM subject s LEFT JOIN subject c ON c.subject_id = s.canonical_id
     WHERE s.canonical_id <> s.subject_id
       AND c.canonical_id IS DISTINCT FROM s.canonical_id
    UNION
    SELECT s.subject_id, 'key left by an erasure'
      FROM subject s JOIN subject c ON c.subject_id = s.canonical_id
     WHERE s.canonical_id <> s.subject_id
       AND s.dek_ct IS NOT NULL AND c.shredded_at IS NOT NULL
), edge AS (
    SELECT subject_id AS a, canonical_id AS b FROM subject WHERE canonical_id <> subject_id
    UNION SELECT canonical_id, subject_id FROM subject WHERE canonical_id <> subject_id
    UNION SELECT subject_id, master_id FROM identity_link
    UNION SELECT master_id, subject_id FROM identity_link
), person(seed, id) AS (
    SELECT DISTINCT subject_id, subject_id FROM broken
    UNION
    SELECT p.seed, e.b FROM person p JOIN edge e ON e.a = p.id
)
SELECT b.subject_id, b.problem, s.canonical_id, s.dek_ct IS NOT NULL AS holds_key,
       (SELECT bool_or(x.shredded_at IS NOT NULL)
          FROM person p JOIN subject x ON x.subject_id = p.id
         WHERE p.seed = b.subject_id) AS erased_in_part
  FROM broken b JOIN subject s USING (subject_id)
 ORDER BY 1, 2;
