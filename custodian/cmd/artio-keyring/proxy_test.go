package main

import (
	"encoding/json"
	"os"
	"testing"
)

func readEvidence(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a file the test just wrote
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Every evidence record names the outbound proxy, redacted, or null.
func TestEvidenceRecordsTheProxy(t *testing.T) {
	old := evidenceProxy
	t.Cleanup(func() { evidenceProxy = old })
	dir := t.TempDir()

	evidenceProxy = nil
	path, err := writeEvidence(dir, "erase", "s1", map[string]any{"subject": "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := readEvidence(t, path)["proxy"]; !ok || v != nil {
		t.Fatalf("no proxy: evidence proxy = %v (present %v), want null", v, ok)
	}

	evidenceProxy = "http://REDACTED@proxy.example:3128"
	path, err = writeEvidence(dir, "erase", "s2", map[string]any{"subject": "s2"})
	if err != nil {
		t.Fatal(err)
	}
	if v := readEvidence(t, path)["proxy"]; v != "http://REDACTED@proxy.example:3128" {
		t.Fatalf("evidence proxy = %v", v)
	}
}
