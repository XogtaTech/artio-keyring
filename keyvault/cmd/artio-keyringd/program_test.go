package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The program as it is installed, with whatever schema and modules it was built with: it makes a vault in an empty
// database, takes somebody in, and erases them. ci/standalone.sh builds it from the released modules alone and names it in
// ARTIO_KEYRING_PROGRAM.
func TestTheProgramMakesAVaultAndErases(t *testing.T) {
	program, dsn := os.Getenv("ARTIO_KEYRING_PROGRAM"), os.Getenv("ARTIO_KEYRING_TEST_DSN")
	if program == "" || dsn == "" {
		t.Skip("ARTIO_KEYRING_PROGRAM and ARTIO_KEYRING_TEST_DSN name a program and a throwaway Postgres; ci/standalone.sh sets both")
	}
	mayLock(t)
	ctx, done := context.WithTimeout(context.Background(), 2*time.Minute)
	defer done()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	drop := func() { _, _ = admin.Exec(context.Background(), `DROP DATABASE IF EXISTS the_program WITH (FORCE)`) }
	drop()
	if _, err := admin.Exec(ctx, `CREATE DATABASE the_program`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(drop)
	at, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	at.Path = "/the_program"
	db, err := pgx.Connect(ctx, at.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })

	dir := t.TempDir()
	const token, capability = "11111111111111111111111111111111", "22222222222222222222222222222222"
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, AckEnvName + "=i accept that keys minted now may not survive a failover"}
	for v, s := range map[string]string{
		DSNEnv: at.String(), OperationalKEKEnv: strings.Repeat("a1", 32), RestrictedKEKEnv: strings.Repeat("b2", 32), APITokenEnv: token, RestrictedCapabilityEnv: capability,
	} {
		file := filepath.Join(dir, v)
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		env = append(env, v+"_FILE="+file)
	}
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the program under test, which ci/standalone.sh names
	run := exec.CommandContext(ctx, program, "-migrate") // #nosec G204 -- the program under test, which ci/standalone.sh names
	run.Env = env
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("-migrate: %v\n%s", err, out)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	// The last is for a Mac, which has no such protection. On Linux it lets nothing off.
	args := []string{"-addr", addr, "-dev-allow-plaintext", "-skip-replication-gate", "a test with one server", "-dev-allow-unprotected-memory"}
	var said bytes.Buffer
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the program under test, which ci/standalone.sh names
	daemon := exec.CommandContext(ctx, program, args...) // #nosec G204 -- the program under test, which ci/standalone.sh names
	daemon.Env, daemon.Stdout, daemon.Stderr = env, &said, &said
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() { _ = daemon.Process.Kill(); _ = daemon.Wait() }
	t.Cleanup(stop)
	ask := func(path string, body any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("authorization", "Bearer "+token)
		r.Header.Set("x-restricted-capability", capability)
		r.Header.Set("content-type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0, nil
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		_ = json.Unmarshal(b, &out)
		return resp.StatusCode, out
	}
	sealed := func() string {
		code, out := 0, map[string]any(nil)
		for i := 0; i < 100 && code != http.StatusOK; i++ {
			if code, out = ask("/v1/encrypt", map[string]any{"dataset": "d", "subjects": []string{"customer:1"}, "values": []string{"a value"}}); code != http.StatusOK {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if code != http.StatusOK {
			stop()
			t.Fatalf("taking somebody in: %d %v\n%s", code, out, said.String())
		}
		return fmt.Sprint(out["values"].([]any)[0])
	}()
	open := map[string]any{"subjects": []string{"customer:1"}, "values": []string{sealed}}
	if code, out := ask("/v1/decrypt", open); code != http.StatusOK || fmt.Sprint(out["values"]) != "[a value]" {
		t.Fatalf("opening it: %d %v", code, out)
	}
	var key []byte
	if err := db.QueryRow(ctx, `SELECT dek_ct FROM subject WHERE subject_id = 'customer:1'`).Scan(&key); err != nil || len(key) == 0 {
		t.Fatalf("no key in the database: %v", err)
	}
	if code, out := ask("/v1/erase", map[string]any{"subject": "customer:1", "reason": "a test"}); code != http.StatusOK {
		t.Fatalf("erasing: %d %v", code, out)
	}
	if code, out := ask("/v1/decrypt", open); code != http.StatusGone {
		t.Errorf("opening it after the erasure: %d %v", code, out)
	}
	// In no row of any table, and in the tables that this release has.
	tables, err := db.Query(ctx, `SELECT format('%I', relname) FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(tables, pgx.RowTo[string])
	if err != nil || len(names) < 20 {
		t.Fatalf("%d tables, %v", len(names), err)
	}
	for _, n := range names {
		var there bool
		// nosemgrep: go.lang.security.audit.sqli.pgx-sqli.pgx-sqli -- test only: a table's name, which Postgres has quoted
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+n+` r WHERE strpos(r::text, $1) > 0)`, hex.EncodeToString(key)).Scan(&there); err != nil || there {
			t.Errorf("the key is in %s: %v, %v", n, there, err)
		}
	}
	for _, n := range []string{"clean_run", "erased_note", "vault_dump", "dump_word"} {
		// nosemgrep: go.lang.security.audit.sqli.pgx-sqli.pgx-sqli -- test only: one of the four names above
		if _, err := db.Exec(ctx, `SELECT 1 FROM `+n); err != nil {
			t.Errorf("the program was built with an older schema: %v", err)
		}
	}
}

// mayLock is whether the program may lock its memory here, as it does with keys in it: on Linux a user's limit is low. ci/standalone.sh
// raises it first.
func mayLock(t *testing.T) {
	t.Helper()
	const memlock = 8 // RLIMIT_MEMLOCK
	var l syscall.Rlimit
	if runtime.GOOS != "linux" || os.Geteuid() == 0 || syscall.Getrlimit(memlock, &l) != nil || l.Cur > 1<<40 {
		return
	}
	t.Fatalf("the program locks its memory, and here only %d kB may be locked: sudo prlimit --pid $$ --memlock=unlimited:unlimited", l.Cur/1024)
}
