package main

import (
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// A read-only vault starts with no restricted KEK configured, and loads none.
func TestReadOnlyVaultLoadsNoRestrictedKEK(t *testing.T) {
	set, err := restrictedKEKFor(mapEnv{OperationalKEKEnv: kek1}, pgstore.RoleReadOnly, 1, parseKEK)
	if err != nil {
		t.Fatal(err)
	}
	if set != nil {
		t.Fatal("a read-only vault loaded a restricted KEK")
	}
}

// Supplied in any form, the restricted KEK stops a read-only vault from
// starting, and a supplied file is never opened: this one is world-readable,
// which reading it would have refused with ErrPermissions instead.
func TestReadOnlyVaultRefusesASuppliedRestrictedKEK(t *testing.T) {
	for _, name := range []string{
		RestrictedKEKEnv, RestrictedKEKEnv + secretenv.FileSuffix,
		RestrictedPriorKEKEnv, RestrictedPriorKEKEnv + secretenv.FileSuffix,
	} {
		t.Run(name, func(t *testing.T) {
			val := kek2
			if strings.HasSuffix(name, secretenv.FileSuffix) {
				val = secretFile(t, kek2, 0o644)
			} else if strings.Contains(name, "PRIOR") {
				val = "1:" + kek2
			}
			env := mapEnv{name: val}
			set, err := restrictedKEKFor(env, pgstore.RoleReadOnly, 1, parseKEK)
			if err == nil || set != nil {
				t.Fatalf("a read-only vault accepted %s", name)
			}
			if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "read-only") {
				t.Errorf("the refusal does not name %s and the role: %v", name, err)
			}
			if strings.Contains(err.Error(), kek2) {
				t.Error("the refusal echoes key material")
			}
		})
	}
}

// A primary still requires it, from the variable or the file.
func TestPrimaryVaultStillRequiresTheRestrictedKEK(t *testing.T) {
	if _, err := restrictedKEKFor(mapEnv{}, pgstore.RolePrimary, 1, parseKEK); err == nil {
		t.Fatal("a primary started without the restricted KEK")
	}
	env := mapEnv{RestrictedKEKEnv + secretenv.FileSuffix: secretFile(t, kek2, 0o400)}
	set, err := restrictedKEKFor(env, pgstore.RolePrimary, 1, parseKEK)
	if err != nil || set == nil {
		t.Fatalf("primary: set %v, err %v", set, err)
	}
}
