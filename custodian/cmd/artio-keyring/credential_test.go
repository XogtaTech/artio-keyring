package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xogtatech/artio-keyring/core/secretenv"
)

func TestCredentialFromFileOrEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv(APITokenEnv+"_FILE", p)
	if got, err := credential(processEnv{}, APITokenEnv); err != nil || got != "from-file" {
		t.Fatalf("file: %q, %v", got, err)
	}

	t.Setenv(APITokenEnv+"_FILE", "")
	t.Setenv(APITokenEnv, "from-env")
	if got, err := credential(processEnv{}, APITokenEnv); err != nil || got != "from-env" {
		t.Fatalf("env: %q, %v", got, err)
	}
	if _, ok := os.LookupEnv(APITokenEnv); ok {
		t.Error("the token is still in the environment after it was read")
	}

	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(APITokenEnv+"_FILE", p)
	if _, err := credential(processEnv{}, APITokenEnv); !errors.Is(err, secretenv.ErrPermissions) {
		t.Fatalf("readable file: err = %v", err)
	}
}
