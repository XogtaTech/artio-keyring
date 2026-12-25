// Package open constructs a KMS provider by name. It is the only package that
// knows which providers there are.
package open

import (
	"fmt"
	"slices"
	"strings"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/awskms"
	"github.com/xogtatech/artio-keyring/kms/azurekv"
	"github.com/xogtatech/artio-keyring/kms/gcpkms"
	"github.com/xogtatech/artio-keyring/kms/rangerkms"
	"github.com/xogtatech/artio-keyring/kms/vaulttransit"
)

var providers = map[string]func(secret Secret) (kms.Provider, error){
	"vault-transit":  func(s Secret) (kms.Provider, error) { return vaulttransit.New(s) },
	"ranger-kms":     func(s Secret) (kms.Provider, error) { return rangerkms.New(s) },
	"aws-kms":        func(s Secret) (kms.Provider, error) { return awskms.New(s) },
	"gcp-kms":        func(s Secret) (kms.Provider, error) { return gcpkms.New(s) },
	"azure-keyvault": func(s Secret) (kms.Provider, error) { return azurekv.New(s) },
}

// Secret reads a credential by the caller's own rule: from NAME_FILE. An unset
// one is "" and no error.
type Secret = func(name string) (string, error)

// Names lists the providers, for a flag's help and its error.
func Names() string {
	var out []string
	for n := range providers {
		out = append(out, n)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// New returns the provider called name, configured from its service's own
// environment variables. It connects to nothing.
func New(name string, secret Secret) (kms.Provider, error) {
	f, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown KMS %q; use one of %s", name, Names())
	}
	p, err := f(secret)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return p, nil
}
