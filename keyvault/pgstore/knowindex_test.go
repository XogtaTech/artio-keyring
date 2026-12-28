package pgstore

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// An index file that the vault does not know of, met by a daemon that cannot tell it, as no standby is in sync.
func TestAnIndexFileThatTheVaultCannotBeToldOf(t *testing.T) {
	ctx, quiet := context.Background(), slog.New(slog.DiscardHandler)
	s, pool := testStore(t)
	if _, err := s.Keys(ctx, "d", subjectsN(3)); err != nil {
		t.Fatal(err)
	}
	built := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, built); err != nil { // the vault never had a standby yet, so this one is known
		t.Fatal(err)
	}
	do(t, pool, `UPDATE vault_state SET has_ever_enforced = true, first_enforced_at = now()`)
	s.skipReplicationGate = false
	raw, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	system := ""
	if err := pool.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&system); err != nil {
		t.Fatal(err)
	}
	copied := func() (path string) {
		path = filepath.Join(t.TempDir(), "resolve.idx")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	where := func(path string) string { host, abs := whereIs(path); return abs + " on " + host }
	there := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	notes := func() (h remains.HostNotes, count func() int) {
		h = remains.HostNotes(t.TempDir())
		for _, d := range []string{"clean", "daemon"} {
			if err := os.Mkdir(filepath.Join(string(h), d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return h, func() int { all, _ := os.ReadDir(filepath.Join(string(h), "daemon")); return len(all) }
	}

	h, noted := notes()
	if err := s.KnowIndex(ctx, built, h, quiet); err != nil || !there(built) || noted() != 0 {
		t.Errorf("one that is known: %v, there %v, %d notes", err, there(built), noted())
	}
	// Nobody would read a note: clean was never here.
	if p := copied(); true {
		if err := s.KnowIndex(ctx, p, h, quiet); err != nil || there(p) || noted() != 0 {
			t.Errorf("without a sign: %v, there %v, %d notes", err, there(p), noted())
		}
	}
	if _, err := h.Sign("another cluster"); err != nil {
		t.Fatal(err)
	}
	if p := copied(); true {
		if err := s.KnowIndex(ctx, p, h, quiet); err != nil || there(p) {
			t.Errorf("with the sign of another cluster: %v, there %v", err, there(p))
		}
	}
	if _, err := h.Sign(system); err != nil {
		t.Fatal(err)
	}
	// The test's Postgres can be in a container, and so be another host.
	was := hostAddrs
	defer func() { hostAddrs = was }()
	hostAddrs = func() bool { return true }
	p := copied()
	if err := s.KnowIndex(ctx, p, h, quiet); err != nil || !there(p) || noted() != 1 {
		t.Errorf("with a sign: %v, there %v, %d notes", err, there(p), noted())
	}
	hostAddrs = func() bool { return false }
	if q := copied(); true {
		if err := s.KnowIndex(ctx, q, h, quiet); err != nil || there(q) || noted() != 1 {
			t.Errorf("with the database elsewhere: %v, there %v, %d notes", err, there(q), noted())
		}
	}
	hostAddrs = func() bool { return true }
	keep := func(p string) {
		short, done := context.WithTimeout(ctx, 3*time.Second)
		defer done()
		s.UseMappedIndex(p)
		s.KeepIndexClean(short, quiet)
	}
	// The row alone does not take the note away: with no standby that has it, the vault can forget it in a failover.
	if err := remains.Seen(ctx, pool, "index", indexName(p), where(p)); err != nil {
		t.Fatal(err)
	}
	if err := s.KnowIndex(ctx, p, h, quiet); err != nil || !there(p) || noted() != 1 {
		t.Errorf("with a row that no standby has: %v, there %v, %d notes", err, there(p), noted())
	}
	if keep(p); noted() != 1 {
		t.Errorf("with a row that no standby has the daemon took the note away: %d", noted())
	}
	// Nor is there none when the vault knows of the file already: this server can be the only one that does.
	if err := h.Drop(p); err != nil || noted() != 0 {
		t.Fatal(err, noted())
	}
	if err := s.KnowIndex(ctx, p, h, quiet); err != nil || !there(p) || noted() != 1 {
		t.Errorf("known, and no standby has the row: %v, there %v, %d notes", err, there(p), noted())
	}
	if err := h.Drop(p); err != nil {
		t.Fatal(err)
	}
	s.UseIndexNotes(h)
	if _, err := s.BuildIndex(ctx, p); err != nil || noted() != 1 {
		t.Errorf("a build of one that is known, and no standby has the row: %v, %d notes", err, noted())
	}
	// Once it can be told it is, and the note goes.
	do(t, pool, `DELETE FROM clean_place WHERE about = '`+where(p)+`'`)
	s.skipReplicationGate = true
	if err := s.KnowIndex(ctx, p, h, quiet); err != nil || !there(p) {
		t.Errorf("once the vault can be told: %v, there %v", err, there(p))
	}
	if keep(p); noted() != 0 {
		t.Errorf("once the vault can be told: %d notes", noted())
	}
	// One that serves a standby tells nobody. The primary writes the file down, and that takes the note away.
	s.skipReplicationGate, s.role = false, RoleReadOnly
	if q := copied(); true {
		if err := s.KnowIndex(ctx, q, h, quiet); err != nil || !there(q) || noted() != 1 {
			t.Errorf("on a standby: %v, there %v, %d notes", err, there(q), noted())
		}
		if keep(q); noted() != 1 {
			t.Errorf("on a standby, before the primary has written it down: %d notes", noted())
		}
		if err := remains.Seen(ctx, pool, "index", indexName(q), where(q)); err != nil {
			t.Fatal(err)
		}
		if keep(q); noted() != 0 {
			t.Errorf("on a standby, once the primary has written it down: %d notes", noted())
		}
	}
	// A file that is gone needs no note, whoever finds that out.
	s.role = RolePrimary
	for name, gone := range map[string]func(q string) error{
		"-delete-index": func(q string) error { _, err := DeleteIndex(ctx, q, h); return err },
		"a start without the file": func(q string) error {
			return errors.Join(os.Remove(q), s.KnowIndex(ctx, q, h, quiet))
		},
	} {
		q := copied()
		if err := s.KnowIndex(ctx, q, h, quiet); err != nil || noted() != 1 {
			t.Fatal(err, noted())
		}
		if err := gone(q); err != nil || there(q) || noted() != 0 {
			t.Errorf("%s: %v, there %v, %d notes", name, err, there(q), noted())
		}
	}
	// An empty place where the file was can be a disk that is not mounted.
	if q := copied(); true {
		if err := s.KnowIndex(ctx, q, h, quiet); err != nil || noted() != 1 {
			t.Fatal(err, noted())
		}
		dir, away := filepath.Dir(q), filepath.Join(t.TempDir(), "away")
		if err := errors.Join(os.Rename(dir, away), os.Mkdir(dir, 0o700)); err != nil {
			t.Fatal(err)
		}
		if err := s.KnowIndex(ctx, q, h, quiet); err != nil || noted() != 1 {
			t.Errorf("a start without the disk: %v, %d notes", err, noted())
		}
		if _, err := DeleteIndex(ctx, q, h); err == nil || !strings.Contains(err.Error(), "mounted") || noted() != 1 {
			t.Errorf("-delete-index without the disk: %v, %d notes", err, noted())
		}
		if err := errors.Join(os.RemoveAll(dir), os.Rename(away, dir)); err != nil {
			t.Fatal(err)
		}
		if _, err := DeleteIndex(ctx, q, h); err != nil || there(q) || noted() != 0 {
			t.Errorf("-delete-index with it back: %v, there %v, %d notes", err, there(q), noted())
		}
	}
	// Another file is no index. It is neither used nor removed, wherever the notes are.
	if q := filepath.Join(t.TempDir(), "other.file"); true {
		if err := os.WriteFile(q, []byte("not an index\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.KnowIndex(ctx, q, remains.HostNotes(t.TempDir()), quiet); err == nil || !strings.Contains(err.Error(), q) || !there(q) {
			t.Errorf("a file that is no index: %v, there %v", err, there(q))
		}
	}
	// Another vault's file is left alone.
	s.skipReplicationGate = false
	do(t, pool, `UPDATE vault_state SET vault_id = gen_random_uuid()`)
	if q := copied(); true {
		if err := s.KnowIndex(ctx, q, remains.HostNotes(t.TempDir()), quiet); err == nil || !there(q) {
			t.Errorf("another vault's file: %v, there %v", err, there(q))
		}
	}
}

// A copy that has the name too does not take the place of the first one in what the vault knows.
func TestACopyWithTheSameNameGetsOneOfItsOwn(t *testing.T) {
	ctx, quiet := context.Background(), slog.New(slog.DiscardHandler)
	s, pool := testStore(t)
	path := filepath.Join(t.TempDir(), "resolve.idx")
	if _, err := s.BuildIndex(ctx, path); err != nil {
		t.Fatal(err)
	}
	do(t, pool, `UPDATE clean_place SET about = '/srv/resolve.idx on the-first-host' WHERE kind = 'index'`)
	if err := s.KnowIndex(ctx, path, remains.HostNotes(t.TempDir()), quiet); err != nil {
		t.Fatal(err)
	}
	var places int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM clean_place WHERE kind = 'index'`).Scan(&places); err != nil || places != 2 {
		t.Errorf("the vault asks for %d places, %v", places, err)
	}
}
