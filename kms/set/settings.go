package set

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/xogtatech/artio-keyring/kms"
)

// settingsFile holds a KMS's settings as NAME=value, one to a line. A value that
// starts with @ is a file beside it.
const settingsFile = "kms.env"

type settings map[string]string

func readSettings(dir string) (settings, error) {
	raw, err := os.ReadFile(filepath.Join(dir, settingsFile)) // #nosec G304 -- the vault's or the custodian's own identity
	if err != nil {
		return nil, fmt.Errorf("the KMS identity: %w", err)
	}
	s := settings{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s: a line is not NAME=value", filepath.Join(dir, settingsFile))
		}
		if file, ok := strings.CutPrefix(value, "@"); ok {
			value = filepath.Join(dir, filepath.Base(file))
		}
		s[name] = value
	}
	return s, nil
}

// Get implements kms.Settings. What the machine or its platform sets, and no operator
// for one KMS, is taken from the environment.
func (s settings) Get(name string) string {
	if ofThePlatform(name) {
		return os.Getenv(name)
	}
	if v, ok := s[name]; ok {
		return v
	}
	switch {
	case name == "ARTIO_TLS_MIN",
		// Not taken by any provider, and refused by the one that is asked for it: it has
		// to see it, or it would use the node's identity in place of the pod's.
		name == "AWS_WEB_IDENTITY_TOKEN_FILE",
		slices.Contains(podIdentity, name) && s.podIdentity():
		return os.Getenv(name)
	}
	return ""
}

// ofThePlatform is whether name is of a platform's credential agent: its address, and what
// proves to it who asks. They come from the environment, all of them. One of them from the
// settings would send the platform's own credential, or the contents of any file, to an
// address that no approver saw: an identity is renewed without one.
func ofThePlatform(name string) bool {
	return strings.HasPrefix(name, "AWS_CONTAINER_") || name == "IDENTITY_ENDPOINT" || name == "IDENTITY_HEADER"
}

// check refuses settings that would be passed over.
func (s settings) check() error {
	for _, name := range slices.Sorted(maps.Keys(s)) {
		if ofThePlatform(name) {
			return fmt.Errorf("%s has %s, which the platform sets in the environment and nobody else: take it out", settingsFile, name)
		}
	}
	return nil
}

// podIdentity is what a platform sets in a pod for one identity, which is several
// names: they are taken together or not at all, and an identity in the settings is
// never completed with a part of another.
var podIdentity = []string{"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST"}

func (s settings) podIdentity() bool {
	for _, name := range append([]string{"AZURE_CLIENT_SECRET_FILE", "AZURE_KMS_ACCESS_TOKEN_FILE"}, podIdentity...) {
		if s[name] != "" {
			return false
		}
	}
	return os.Getenv("AZURE_FEDERATED_TOKEN_FILE") != ""
}

// Secret implements kms.Settings: from NAME_FILE, a file its owner alone may read.
func (s settings) Secret(name string) (string, error) {
	if s[name] != "" {
		return "", fmt.Errorf("%s holds the credential itself; put it in a file and set %s_FILE=@<file>", name, name)
	}
	path := s[name+"_FILE"]
	if path == "" {
		return "", nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	if !kms.Private(path, fi) {
		return "", fmt.Errorf("%s_FILE: %s is open to others; make it a file of mode 0400, or root's of mode 0440 with the service's group", name, path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- as above
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// sameLogin is whether two identities are one to the KMS: the same settings, and the
// same credentials in the files they name or, where neither names any, the machine's.
func sameLogin(a, b string) bool {
	of := func(dir string) (settings, error) {
		s, err := readSettings(dir)
		for name, v := range s {
			if strings.HasPrefix(v, dir+string(filepath.Separator)) {
				raw, err := os.ReadFile(v) // #nosec G304 -- a file of that identity
				if err != nil {
					return nil, err
				}
				s[name] = string(raw)
			}
		}
		return s, err
	}
	x, err1 := of(a)
	y, err2 := of(b)
	return err1 == nil && err2 == nil && maps.Equal(x, y)
}
