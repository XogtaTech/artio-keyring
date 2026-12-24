package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// Every operation the replication gate refuses answers 503 with retry-after:
// permitted, not possible yet. 410 would say the subject has been erased and
// 500 would say the vault is broken.
//
// The single-node test database has no standby. A skip that lapses at once
// brings the gate back, which also covers that refusal; it used to be a 500.
func TestAReplicationRefusalIsRetryable(t *testing.T) {
	h, store := testServiceWithStore(t)
	if code, body := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1"],"values":["x"],"retention_class":"aml"}`, ""); code != 200 {
		t.Fatalf("seeding: %d %v", code, body)
	}
	if err := store.AuthoriseSkip(context.Background(), "test", pgstore.AcknowledgementPhrase, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)

	for _, c := range []struct{ path, body, wants, note string }{
		{"/v1/erase", `{"subject":"a:1","reason":"DSR-1"}`, "erasure is paused", "nothing was destroyed"},
		{"/v1/purge", `{"subject":"a:1","reason":"vacated","early":true}`, "purging is paused", "nothing was purged"},
		{"/v1/encrypt", `{"dataset":"d","subjects":["b:2"],"values":["x"]}`, "retention holds are paused", "already exist"},
		{"/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["x"],"retention_class":"aml"}`, "retention holds are paused", "retention class"},
		{"/v1/link", `{"subject":"a:1","master":"MC:1","authority":"MDM","reference":"M-1"}`, "linking is paused", "nothing was linked"},
		{"/v1/investigate", `{"subject":"a:1","authority":"FIU","reference":"SAR-1"}`, "investigation is paused", "the key was not read"},
	} {
		r := httptest.NewRequest("POST", c.path, strings.NewReader(c.body))
		r.Header.Set("authorization", testToken)
		r.Header.Set("x-restricted-capability", "test-cap")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("retry-after") == "" {
			t.Errorf("%s: %d, retry-after %q, want 503 with one; %s", c.path, w.Code, w.Header().Get("retry-after"), w.Body)
		}
		if strings.Contains(w.Body.String(), `"key"`) {
			t.Errorf("%s: a refusal carries a key", c.path)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if e, _ := out["error"].(string); !strings.Contains(e, c.wants) {
			t.Errorf("%s: error = %q, want %q", c.path, e, c.wants)
		}
		if n, _ := out["note"].(string); !strings.Contains(n, c.note) {
			t.Errorf("%s: note = %q, want %q", c.path, n, c.note)
		}
	}
	if _, body := call(t, h, "GET", "/v1/subject?subject=a:1", "", "test-cap"); body["state"] != "live" {
		t.Errorf("after the refusals a:1 is %v, want live", body["state"])
	}
}

// An attestation made under a skipped gate says no standby confirmed it.
func TestAttestationSaysWhetherAStandbyConfirmedIt(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1"],"values":["x"]}`, "")
	code, att := call(t, h, "POST", "/v1/erase", `{"subject":"a:1","reason":"DSR-1"}`, "test-cap")
	if code != 200 {
		t.Fatalf("erase: %d %v", code, att)
	}
	rep, _ := att["replication"].(map[string]any)
	if rep["confirmed_on_standby"] != false || rep["note"] == nil {
		t.Errorf("replication = %v, want confirmed_on_standby false with a note", rep)
	}
}
