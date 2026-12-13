package api

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// /v1/investigate on a read-only vault is a clean 403 naming the primary, not
// a 500 from a missing key: the vault never holds the restricted KEK.
func TestInvestigateOnAReadOnlyVaultIsRefused(t *testing.T) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	k, err := subjectkey.NewKEK(raw, 1, "operational")
	if err != nil {
		t.Fatal(err)
	}
	op, err := subjectkey.NewSet(k)
	if err != nil {
		t.Fatal(err)
	}
	// Never dialled: the refusal comes before the database.
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := pgstore.New(pgstore.Options{Pool: pool, Operational: op, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	h := Routes(Options{
		Store: store, RestrictedCapability: "test-cap", APIToken: testToken,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	code, body := call(t, h, "POST", "/v1/investigate",
		`{"subject":"a:1","authority":"FIU","reference":"SAR-1"}`, "test-cap")
	if code != http.StatusForbidden {
		t.Fatalf("investigate on a read-only vault: %d %v, want 403", code, body)
	}
}
