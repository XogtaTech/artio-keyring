// Package open constructs a KMS provider by name. It is the only package that
// knows which providers there are.
package open

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/awskms"
	"github.com/xogtatech/artio-keyring/kms/azurekv"
	"github.com/xogtatech/artio-keyring/kms/gcpkms"
	"github.com/xogtatech/artio-keyring/kms/rangerkms"
	"github.com/xogtatech/artio-keyring/kms/vaulttransit"
)

var providers = map[string]func(kms.Settings) (kms.Provider, error){
	"vault-transit":  func(s kms.Settings) (kms.Provider, error) { return vaulttransit.New(s) },
	"ranger-kms":     func(s kms.Settings) (kms.Provider, error) { return rangerkms.New(s) },
	"aws-kms":        func(s kms.Settings) (kms.Provider, error) { return awskms.New(s) },
	"gcp-kms":        func(s kms.Settings) (kms.Provider, error) { return gcpkms.New(s) },
	"azure-keyvault": func(s kms.Settings) (kms.Provider, error) { return azurekv.New(s) },
}

// Names lists the providers, for a flag's help and its error.
func Names() string {
	var out []string
	for n := range providers {
		out = append(out, n)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// New returns the provider called name with its settings. It connects to nothing.
func New(name string, settings kms.Settings) (kms.Provider, error) {
	f, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown KMS %q; use one of %s", name, Names())
	}
	p, err := f(settings)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return p, nil
}

// Environment is a process's own environment as Settings, for one that has a
// single KMS. secret is how it reads a credential.
type Environment struct {
	SecretFrom func(name string) (string, error)
}

// Get implements kms.Settings.
func (Environment) Get(name string) string { return os.Getenv(name) }

// Secret implements kms.Settings.
func (e Environment) Secret(name string) (string, error) { return e.SecretFrom(name) }
