package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// The scenario with a real failover is deploy/testenv/kms.sh; this is what
// follow refuses.
func TestFollowRefusesAnotherVault(t *testing.T) {
	dsn := os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if dsn == "" {
		t.Skip("ARTIO_KEYRING_TEST_DSN is not set; run `make test-db` first")
	}
	ctx := context.Background()
	in := func(schema string) string { return dsn + "&search_path=" + schema }
	open := func(schema string) (*database, string) {
		t.Helper()
		d, err := openDatabase(ctx, in(schema))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			d.pool.Close()
		})
		for _, q := range []string{"DROP SCHEMA IF EXISTS " + schema + " CASCADE", "CREATE SCHEMA " + schema, pgschema.SQL} {
			if _, err := d.pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		id, err := pgstore.VaultID(ctx, d.pool)
		if err != nil {
			t.Fatal(err)
		}
		return d, id
	}
	here, id := open("follow_here")
	_, other := open("follow_other")
	if id == other {
		t.Fatal("two vaults with one id")
	}
	now := func() string {
		t.Helper()
		got, err := pgstore.VaultID(ctx, here.pool)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if err := here.follow(ctx, in("follow_other"), id, pgstore.RolePrimary); err == nil || !strings.Contains(err.Error(), "database of vault "+other) {
		t.Errorf("err = %v, want a refusal of another vault's database", err)
	}
	if err := here.follow(ctx, "postgres://nobody@127.0.0.1:1/x?connect_timeout=1", id, pgstore.RolePrimary); err == nil {
		t.Error("followed a database that does not answer")
	}
	if now() != id {
		t.Error("a refusal moved the pool")
	}
	if err := here.follow(ctx, in("follow_here"), id, pgstore.RolePrimary); err != nil || now() != id {
		t.Errorf("the same vault: %v", err)
	}
	if err := here.follow(ctx, in("follow_other"), other, pgstore.RolePrimary); err != nil || now() != other {
		t.Errorf("the pool did not move: %v", err)
	}
}

func TestAListenerThatEndsIsLoudAndStartedAgain(t *testing.T) {
	var log bytes.Buffer
	was := logger
	logger = slog.New(slog.NewJSONHandler(&log, nil))
	defer func() { logger = was }()
	ctx, cancel := context.WithCancel(context.Background())
	runs := 0
	keepListening(ctx, func() error {
		if runs++; runs == 3 {
			cancel() // and this end is a shutdown
		}
		return nil
	}, time.Millisecond)
	if n := strings.Count(log.String(), `"level":"ERROR"`); runs != 3 || n != 2 {
		t.Errorf("%d runs and %d errors, want 3 and 2: %s", runs, n, log.String())
	}
}
