package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/link"
	"github.com/xogtatech/artio-keyring/core/sealed"
)

// A recipient makes a key pair, an export is sealed to it as the vault seals
// one, and export-open gives the values back in order with the manifest.
func TestExportKeygenAndOpen(t *testing.T) {
	dir := t.TempDir()
	pubPath, privPath := filepath.Join(dir, "r.pub"), filepath.Join(dir, "r.key")
	var out bytes.Buffer
	if err := exportKeygen(&out, pubPath, privPath); err != nil {
		t.Fatal(err)
	}
	var printed map[string]string
	if err := json.Unmarshal(out.Bytes(), &printed); err != nil {
		t.Fatal(err)
	}
	pub, _ := os.ReadFile(pubPath)
	if printed["recipient_key"] != hex.EncodeToString(pub) || printed["fingerprint"] != fingerprint(pub) ||
		!strings.HasPrefix(printed["fingerprint"], "sha256:") {
		t.Fatalf("printed %v", printed)
	}
	if fi, _ := os.Stat(privPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", fi.Mode().Perm())
	}

	pk, err := sealed.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"ada@example.test", "line one\nline two", `quote " and comma ,`}
	var artifact bytes.Buffer
	w, err := sealed.NewWriter(&artifact, pk, sealed.Manifest{
		Recipient: "kyc-vendor", Requester: "risk/kyc-review", RequestID: "req-1",
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC(), Rows: len(values),
		Approvals: []string{"alice", "bob"},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		row, _ := json.Marshal(v)
		if err := w.WriteRow(row); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sealedPath := filepath.Join(dir, "export.sealed")
	if err := os.WriteFile(sealedPath, artifact.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var rows, meta bytes.Buffer
	if err := exportOpen(&rows, &meta, sealedPath, privPath); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&rows)
	for i, want := range values {
		var r struct {
			Row   int    `json:"row"`
			Value string `json:"value"`
		}
		if err := dec.Decode(&r); err != nil || r.Row != i || r.Value != want {
			t.Fatalf("row %d: %+v %v", i, r, err)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(meta.Bytes(), &m); err != nil || m["recipient"] != "kyc-vendor" || m["opened"] != 3.0 {
		t.Fatalf("manifest %s %v", meta.String(), err)
	}

	// Another key does not open it.
	other := filepath.Join(dir, "o.key")
	if err := exportKeygen(&bytes.Buffer{}, filepath.Join(dir, "o.pub"), other); err != nil {
		t.Fatal(err)
	}
	if err := exportOpen(&bytes.Buffer{}, &bytes.Buffer{}, sealedPath, other); err == nil {
		t.Fatal("another key opened the export")
	}
	// A truncated artifact is an error, not a short success.
	if err := os.WriteFile(sealedPath, artifact.Bytes()[:artifact.Len()-20], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exportOpen(&bytes.Buffer{}, &bytes.Buffer{}, sealedPath, privPath); err == nil {
		t.Fatal("a truncated export opened")
	}
}

// ARTIO_KEYRING_URI is https; http only to loopback under the opt-in.
func TestEndpointLinkPolicy(t *testing.T) {
	t.Setenv(link.AllowLoopbackHTTPEnv, "")
	for _, allow := range []bool{false, true} {
		if err := checkEndpoint("http://keyring.internal:18090", allow); !errors.Is(err, link.ErrPlaintext) {
			t.Fatalf("remote http, allow=%v: %v", allow, err)
		}
	}
	if err := checkEndpoint("http://127.0.0.1:18090", false); !errors.Is(err, link.ErrPlaintext) {
		t.Fatalf("loopback http without the flag: %v", err)
	}
	if err := checkEndpoint("http://127.0.0.1:18090", true); err != nil {
		t.Fatalf("loopback http with the flag: %v", err)
	}
	if err := checkEndpoint("https://keyring.internal:18090", false); err != nil {
		t.Fatalf("https: %v", err)
	}
}

// A key that is there stays, and nothing is written where a link leads.
func TestKeygenWritesNewFilesOnly(t *testing.T) {
	dir := t.TempDir()
	priv, pub, there := filepath.Join(dir, "k"), filepath.Join(dir, "k.pub"), filepath.Join(dir, "there")
	if err := exportKeygen(&bytes.Buffer{}, pub, priv); err != nil {
		t.Fatal(err)
	}
	was, _ := os.ReadFile(priv)
	if err := exportKeygen(&bytes.Buffer{}, pub+"2", priv); err == nil {
		t.Error("an earlier key was written over")
	}
	if now, _ := os.ReadFile(priv); !bytes.Equal(was, now) || len(was) == 0 {
		t.Error("the earlier key is another one now")
	}
	if err := os.Symlink(there, priv+"3"); err != nil {
		t.Fatal(err)
	}
	if err := exportKeygen(&bytes.Buffer{}, pub+"3", priv+"3"); err == nil {
		t.Error("the key was written where a link leads")
	}
	if _, err := os.Lstat(there); !os.IsNotExist(err) {
		t.Error("a file was made where a link leads")
	}
}
