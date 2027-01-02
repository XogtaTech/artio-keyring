package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/rotation"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// Both endpoints are restricted. Reading which versions the estate sits under
// tells an attacker how far a rotation has got and so which key is still worth
// stealing; running one is the widest operation the vault has.
func TestTheRotationEndpointsAreRestricted(t *testing.T) {
	h := testService(t)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/rotation", ""},
		{"POST", "/v1/rotate", `{"from":1}`},
	} {
		code, _ := call(t, h, c.method, c.path, c.body, "")
		if code != http.StatusForbidden {
			t.Errorf("%s %s without the capability = %d, want 403", c.method, c.path, code)
		}
	}
}

// Coverage is what an interface showing rotation progress is showing: how many
// live keys sit under each version, and which versions this vault can still
// open.
func TestCoverageReportsWhereTheEstateSits(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1","b:2"],"values":["x","y"]}`, "")

	code, body := call(t, h, "GET", "/v1/rotation", "", "test-cap")
	if code != 200 {
		t.Fatalf("got %d: %v", code, body)
	}
	if body["current_version"] != float64(1) {
		t.Errorf("current_version = %v, want 1", body["current_version"])
	}
	if body["keys_total"] != float64(2) {
		t.Errorf("keys_total = %v, want 2", body["keys_total"])
	}
	byVersion, _ := body["keys_by_version"].(map[string]any)
	if byVersion["1"] != float64(2) {
		t.Errorf("keys_by_version = %v, want both under version 1", byVersion)
	}
	if copies, ok := body["restricted"].(map[string]any); !ok || copies["current_version"] != float64(1) || copies["keys_total"] != float64(0) {
		t.Errorf("restricted = %v, want no copy, under a KEK at version 1", body["restricted"])
	}
}

// An unapproved rotation is refused with 403 and moves nothing. It is not 400:
// the request was well formed, it was simply not permitted.
func TestAnUnapprovedRotationIsRefusedOverHTTP(t *testing.T) {
	h := testService(t)
	call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a:1"],"values":["x"]}`, "")

	payload, _ := json.Marshal(map[string]any{
		"from": 1,
		"authorization": map[string]any{
			"Request": map[string]any{"From": 1, "To": 2},
			"Merged":  true,
		},
	})
	code, body := call(t, h, "POST", "/v1/rotate", string(payload), "test-cap")
	if code != http.StatusForbidden {
		t.Fatalf("an unapproved rotation returned %d, want 403: %v", code, body)
	}
	if body["rewrapped"] != float64(0) {
		t.Errorf("a refused rotation reported %v rows moved", body["rewrapped"])
	}
	// And nothing moved.
	_, after := call(t, h, "GET", "/v1/rotation", "", "test-cap")
	byVersion, _ := after["keys_by_version"].(map[string]any)
	if byVersion["1"] != float64(1) {
		t.Errorf("a refused rotation moved rows: %v", byVersion)
	}
}

// A caller gets a name for the place, which says nothing and is good for that rotation alone.
func TestAPlaceInARotationIsANameOfTheVaultsOwn(t *testing.T) {
	var p places
	name, err := p.keep(place{kind: "operational", from: 1, after: "customer:1", unopened: 3})
	if err != nil || len(name) != 32 || strings.Contains(name, "customer") {
		t.Fatal(name, err)
	}
	if at, ok := p.find(name, "operational", 1); !ok || at.after != "customer:1" || at.unopened != 3 {
		t.Errorf("%+v, %v", at, ok)
	}
	for _, other := range []struct {
		name, kind string
		from       int
	}{{name, "restricted", 1}, {name, "operational", 2}, {"customer:1", "operational", 1}, {"", "operational", 1}} {
		if _, ok := p.find(other.name, other.kind, other.from); ok {
			t.Errorf("%+v is a place", other)
		}
	}
	for range maxPlaces {
		if _, err := p.keep(place{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := p.find(name, "operational", 1); ok || len(p.at) != maxPlaces || len(p.names) != maxPlaces {
		t.Errorf("%d places are kept", len(p.at))
	}
	if code, body := call(t, testService(t), "POST", "/v1/rotate", `{"from":1,"place":"customer:1"}`, "test-cap"); code != http.StatusConflict {
		t.Errorf("a place that the vault never gave: %d, %v", code, body)
	}
}

// A caller cannot have a call look at fewer rows. It would be on record as a rotation that saw them
// all, and that is what lets a start go through with a prior KEK that opens nothing.
func TestACallOfARotationLooksAtAllThatItMay(t *testing.T) {
	h, store := testServiceWithStore(t)
	kek := fixtureKEK(t, "operational")
	next, err := subjectkey.NewKEK(bytes.Repeat([]byte{7}, 32), 2, "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, keks := range [][]*subjectkey.KEK{{kek}, {kek, next}} {
		set, err := subjectkey.NewSet(keks...)
		if err != nil {
			t.Fatal(err)
		}
		store.UseOperationalSet(set)
		if len(keks) == 1 {
			if code, body := call(t, h, "POST", "/v1/encrypt", `{"dataset":"d","subjects":["a:1","b:2","c:3","d:4","e:5"],"values":["1","2","3","4","5"]}`, ""); code != 200 {
				t.Fatal(code, body)
			}
		}
	}
	const head = "9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"
	payload, _ := json.Marshal(map[string]any{"from": 1, "batch": 1, "max": 2, "authorization": rotation.Authorization{
		Request: rotation.Request{From: 1, To: 2}, Repository: "xogtatech/keyring-ops", PullRequest: 41, Requester: "alice", Merged: true, MergeCommit: head,
		Approvals: []rotation.Approval{{Reviewer: "bob", Commit: head}, {Reviewer: "carol", Commit: head}},
	}})
	code, body := call(t, h, "POST", "/v1/rotate", string(payload), "test-cap")
	if code != http.StatusOK || body["rewrapped"] != float64(5) || body["remaining"] != float64(0) || body["place"] != nil {
		t.Errorf("with a max of 2 it is %d, %v", code, body)
	}
}

// Somebody who reads what is left keeps a KEK for it, or not. A row that did not open can be erased before the rotation is through.
func TestWhatARotationLeft(t *testing.T) {
	for want, c := range map[string][2]int{
		"3 keys do not open under version 1 and were left under it. The vault's log names them. Every other one was moved":                                                                            {3, 3},
		"3 keys do not open under version 1 and were left under it. The vault's log names them. 2 more are left for another reason, such as a write that held them: run the rotation again for those": {3, 5},
		"3 keys do not open under version 1 and were left under it. The vault's log names them. Only 1 of them are there still: the others were erased or purged meanwhile":                           {3, 1},
	} {
		if got := leftWords("keys", 1, c[0], c[1]); got != want {
			t.Errorf("%v: %s", c, got)
		}
	}
}

// A request that could not get hold of a person's identifiers has done nothing, and says so and when to try again.
func TestIdentifiersThatMoveAreNoFault(t *testing.T) {
	w := httptest.NewRecorder()
	if !(&server{}).writeMoved(w, fmt.Errorf("erasing: %w", pgstore.ErrIdentityMoved), "nothing was destroyed") {
		t.Fatal("it was not answered")
	}
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("retry-after") == "" || !strings.Contains(w.Body.String(), "nothing was destroyed") {
		t.Errorf("%d, %v, %s", w.Code, w.Header(), w.Body)
	}
	if (&server{}).writeMoved(httptest.NewRecorder(), errors.New("another"), "x") {
		t.Error("another error was answered with it")
	}
}
