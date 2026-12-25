package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
