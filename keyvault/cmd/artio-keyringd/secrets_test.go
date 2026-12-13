package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/secretenv"
)

type mapEnv map[string]string

func (m mapEnv) Lookup(n string) (string, bool) { v, ok := m[n]; return v, ok }
func (m mapEnv) Unset(n string)                 { delete(m, n) }

const (
	kek1 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	kek2 = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
	kek3 = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
)

func secretFile(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func versions(t *testing.T, env mapEnv) []int {
	t.Helper()
	set, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational")
	if err != nil {
		t.Fatal(err)
	}
	return set.Versions()
}

func TestKEKFromFile(t *testing.T) {
	env := mapEnv{
		OperationalKEKEnv + "_FILE":      secretFile(t, kek3+"\n", 0o400),
		OperationalPriorKEKEnv + "_FILE": secretFile(t, "1:"+kek1+"\n2:"+kek2+"\n", 0o600),
	}
	if got := versions(t, env); len(got) != 3 {
		t.Fatalf("versions = %v, want 1, 2 and 3", got)
	}
}

// The compatible path: still works, and leaves nothing in the environment.
func TestKEKFromEnvIsRemovedFromTheEnvironment(t *testing.T) {
	env := mapEnv{OperationalKEKEnv: kek3, OperationalPriorKEKEnv: "1:" + kek1 + ", 2:" + kek2}
	if got := versions(t, env); len(got) != 3 {
		t.Fatalf("versions = %v, want three", got)
	}
	for _, n := range []string{OperationalKEKEnv, OperationalPriorKEKEnv} {
		if _, ok := env[n]; ok {
			t.Errorf("%s is still in the environment after the KEK was read", n)
		}
	}
}

func TestKEKFileReadableByOthersIsRefused(t *testing.T) {
	env := mapEnv{OperationalKEKEnv + "_FILE": secretFile(t, kek3, 0o644)}
	_, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational")
	if !errors.Is(err, secretenv.ErrPermissions) {
		t.Fatalf("err = %v, want ErrPermissions", err)
	}
}

func TestKEKInBothPlacesIsRefused(t *testing.T) {
	env := mapEnv{OperationalKEKEnv: kek3, OperationalKEKEnv + "_FILE": secretFile(t, kek3, 0o400)}
	_, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational")
	if !errors.Is(err, secretenv.ErrBoth) {
		t.Fatalf("err = %v, want ErrBoth", err)
	}
}

func TestKEKMissingNamesBothForms(t *testing.T) {
	_, err := kekSetFrom(mapEnv{}, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational")
	if err == nil || !strings.Contains(err.Error(), OperationalKEKEnv+"_FILE") {
		t.Fatalf("err = %v, want it to name %s_FILE", err, OperationalKEKEnv)
	}
}

// A malformed prior entry is key material; the error must not echo it.
func TestMalformedPriorDoesNotEchoTheKey(t *testing.T) {
	env := mapEnv{OperationalKEKEnv: kek3, OperationalPriorKEKEnv: kek1}
	_, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational")
	if err == nil {
		t.Fatal("a prior entry without a version was accepted")
	}
	if strings.Contains(err.Error(), kek1[:16]) {
		t.Fatalf("the error repeats the key: %v", err)
	}
}

func TestSecretStringFromFile(t *testing.T) {
	env := mapEnv{APITokenEnv + "_FILE": secretFile(t, "tok\n", 0o400)}
	got, err := secretString(env, APITokenEnv)
	if err != nil || got != "tok" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestProcessEnvUnsetsLegacyNameToo(t *testing.T) {
	t.Setenv("KEYRING_API_TOKEN", "old")
	got, err := secretString(processEnv{}, APITokenEnv)
	if err != nil || got != "old" {
		t.Fatalf("got %q, %v; want the legacy value", got, err)
	}
	if _, ok := os.LookupEnv("KEYRING_API_TOKEN"); ok {
		t.Error("the legacy variable is still set after its secret was read")
	}
}
