package api

import (
	"context"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// swapToVersionOnly leaves the store holding one KEK version and no other, as
// a vault started without a prior key would be.
func swapToVersionOnly(t *testing.T, store *pgstore.Store, version int) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	only, err := subjectkey.NewKEK(raw, version, "operational")
	if err != nil {
		t.Fatal(err)
	}
	set, err := subjectkey.NewSet(only)
	if err != nil {
		t.Fatal(err)
	}
	store.UseOperationalSet(set)
}

// Liveness and readiness answer different questions, and a vault that cannot
// serve must not be restarted for it: a restart loses the in-memory index,
// which is the one thing a restart is expensive for.
func TestLivenessIsShallowAndUnauthenticated(t *testing.T) {
	h := testService(t)
	code, body := call(t, h, "GET", "/livez", "", "")
	if code != http.StatusOK {
		t.Errorf("livez = %d, want 200", code)
	}
	if body["status"] != "alive" {
		t.Errorf("livez said %v", body["status"])
	}
}

// A healthy vault is ready, and says what it checked.
func TestReadinessReportsWhatItChecked(t *testing.T) {
	h, store := testServiceWithStore(t)
	// A vault that has not loaded its index is genuinely not ready, so load it
	// as a started daemon does before asking.
	if err := store.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, h, "GET", "/readyz", "", "")
	if code != http.StatusOK {
		t.Fatalf("readyz = %d on a healthy vault: %v", code, body)
	}
	if body["ready"] != true {
		t.Errorf("ready = %v: %v", body["ready"], body["not_ready_because"])
	}
	if body["index_loaded"] != true {
		t.Error("a loaded index was not reported as loaded")
	}
	if body["database_reachable"] != true {
		t.Error("a reachable database was not reported as reachable")
	}
	if body["current_kek_version"] != float64(1) {
		t.Errorf("current_kek_version = %v, want 1", body["current_kek_version"])
	}
}

// The check worth having: a vault holding rows under a KEK version it was not
// given can be running, connected and replicated, and still fail every request
// that touches those rows. That is a missing entry in ARTIO_KEYRING_KEK_PRIOR, and it
// is invisible until a request happens to name one of those subjects.
func TestAVaultMissingAKeyForItsRowsIsNotReady(t *testing.T) {
	h, store := testServiceWithStore(t)
	if err := store.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1"],"values":["x"]}`, "")

	// Make the estate hold a version this vault does not: the rows say 1, and
	// the vault is given only 2.
	swapToVersionOnly(t, store, 2)

	code, body := call(t, h, "GET", "/readyz", "", "")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d with an unopenable version present, want 503: %v", code, body)
	}
	if body["ready"] != false {
		t.Error("a vault that cannot open its own rows reported ready")
	}
	unopenable, _ := body["unopenable_versions"].([]any)
	if len(unopenable) != 1 || unopenable[0] != float64(1) {
		t.Errorf("unopenable_versions = %v, want [1]", unopenable)
	}
	reasons, _ := body["not_ready_because"].([]any)
	if len(reasons) == 0 {
		t.Error("readyz refused without saying why")
	}
}

// Probes run every few seconds on every box. They must not each scan the
// estate: the database check is a SELECT 1 and the KEK coverage is read from a
// cached snapshot, so a burst of probes costs one coverage read, not one each.
func TestReadinessProbesShareOneCoverageRead(t *testing.T) {
	h, store := testServiceWithStore(t)
	if err := store.LoadIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1"],"values":["x"]}`, "")
	before := store.CoverageReads()
	for i := 0; i < 30; i++ {
		if code, body := call(t, h, "GET", "/readyz", "", ""); code != http.StatusOK {
			t.Fatalf("readyz = %d: %v", code, body)
		}
		rep := Readiness(store).Run(context.Background())
		if !rep.Ready || !rep.Components["database"].OK || !rep.Components["kek_coverage"].OK {
			t.Fatalf("component readiness = %+v", rep)
		}
	}
	if n := store.CoverageReads() - before; n > 1 {
		t.Errorf("30 probes read coverage %d times, want at most one", n)
	}
}
