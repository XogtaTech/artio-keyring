package pgstore

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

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
	// Once it can be told it is, and the note goes.
	s.skipReplicationGate = true
	if err := s.KnowIndex(ctx, p, h, quiet); err != nil || !there(p) || noted() != 0 {
		t.Errorf("once the vault can be told: %v, there %v, %d notes", err, there(p), noted())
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
