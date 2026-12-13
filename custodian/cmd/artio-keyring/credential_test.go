package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/secretenv"
)

func TestCredentialFromFileOrEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv(APITokenEnv+"_FILE", p)
	if got, err := credential(processEnv{}, APITokenEnv, false); err != nil || got != "from-file" {
		t.Fatalf("file: %q, %v", got, err)
	}

	t.Setenv(APITokenEnv+"_FILE", "")
	t.Setenv(APITokenEnv, "from-env")
	if got, err := credential(processEnv{}, APITokenEnv, false); err != nil || got != "from-env" {
		t.Fatalf("env: %q, %v", got, err)
	}
	if _, ok := os.LookupEnv(APITokenEnv); ok {
		t.Error("the token is still in the environment after it was read")
	}

	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(APITokenEnv+"_FILE", p)
	if _, err := credential(processEnv{}, APITokenEnv, false); !errors.Is(err, secretenv.ErrPermissions) {
		t.Fatalf("readable file: err = %v", err)
	}
}

func TestCredentialFromEnvWarnsOnce(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevWarned := warnOut, envWarnings
	warnOut, envWarnings = &buf, &secretenv.Warnings{}
	t.Cleanup(func() { warnOut, envWarnings = prevOut, prevWarned })

	for range 2 {
		t.Setenv(APITokenEnv, "tok-value")
		if _, err := credential(processEnv{}, APITokenEnv, false); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "warning:"); n != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), APITokenEnv+"_FILE") || strings.Contains(buf.String(), "tok-value") {
		t.Errorf("warning should recommend the _FILE form and never echo the value:\n%s", buf.String())
	}
}

func TestCredentialStrictMode(t *testing.T) {
	t.Setenv(APITokenEnv, "tok-value")
	_, err := credential(processEnv{}, APITokenEnv, true)
	if !errors.Is(err, secretenv.ErrEnvRefused) || !strings.Contains(err.Error(), APITokenEnv+"_FILE") {
		t.Fatalf("err = %v, want a refusal asking for %s_FILE", err, APITokenEnv)
	}
	if _, ok := os.LookupEnv(APITokenEnv); ok {
		t.Error("a refused token was left in the environment")
	}

	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("from-file"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv(APITokenEnv+"_FILE", p)
	t.Setenv(APITokenEnv, "tok-value")
	if _, err := credential(processEnv{}, APITokenEnv, true); !errors.Is(err, secretenv.ErrBoth) {
		t.Fatalf("both set: err = %v, want ErrBoth", err)
	}
	t.Setenv(APITokenEnv, "")
	if got, err := credential(processEnv{}, APITokenEnv, true); err != nil || got != "from-file" {
		t.Fatalf("file under strict mode: %q, %v", got, err)
	}
}
