package set

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	if v, ok := s[name]; ok {
		return v
	}
	if name == "ARTIO_TLS_MIN" || strings.HasPrefix(name, "AWS_CONTAINER_") {
		return os.Getenv(name)
	}
	return ""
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
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s_FILE: %s is open to others; make it a file of mode 0400", name, path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- as above
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}
