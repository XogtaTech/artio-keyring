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

// The mode main resolves with neither switch set refuses the variable, and the
// refusal says what to do about it.
func TestCredentialDefaultRefusesTheVariable(t *testing.T) {
	t.Setenv(secretenv.AllowEnvEnv, "")
	t.Setenv(secretenv.RequireFilesEnv, "")
	strict, err := secretenv.Strict(secretenv.OS, false, false)
	if err != nil || !strict {
		t.Fatalf("default mode: strict = %v, %v", strict, err)
	}
	t.Setenv(APITokenEnv, "tok-value")
	_, err = credential(processEnv{}, APITokenEnv, strict)
	if !errors.Is(err, secretenv.ErrEnvRefused) {
		t.Fatalf("err = %v, want ErrEnvRefused", err)
	}
	for _, want := range []string{APITokenEnv + "_FILE", "-allow-env-secrets", "ARTIO_ALLOW_ENV_SECRETS=1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal should say %q: %v", want, err)
		}
	}
}

// ARTIO_ALLOW_ENV_SECRETS=1 is the opt-in; -require-secret-files still wins.
func TestCredentialOptIn(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevWarned := warnOut, envWarnings
	warnOut, envWarnings = &buf, &secretenv.Warnings{}
	t.Cleanup(func() { warnOut, envWarnings = prevOut, prevWarned })

	t.Setenv(secretenv.AllowEnvEnv, "1")
	strict, err := secretenv.Strict(secretenv.OS, false, false)
	if err != nil || strict {
		t.Fatalf("opted in: strict = %v, %v", strict, err)
	}
	t.Setenv(APITokenEnv, "tok-value")
	if got, err := credential(processEnv{}, APITokenEnv, strict); err != nil || got != "tok-value" {
		t.Fatalf("opted in: %q, %v", got, err)
	}
	if !strings.Contains(buf.String(), "warning:") || !strings.Contains(buf.String(), "ARTIO_ALLOW_ENV_SECRETS") {
		t.Errorf("an opted-in variable should be warned about, naming the opt-in:\n%s", buf.String())
	}
	if strict, _ := secretenv.Strict(secretenv.OS, true, false); !strict {
		t.Error("-require-secret-files should win over ARTIO_ALLOW_ENV_SECRETS=1")
	}
}
