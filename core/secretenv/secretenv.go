// Package secretenv reads a secret from a file named by NAME_FILE, or failing
// that from the environment variable NAME.
//
// The file is the recommended form. An environment variable is readable by
// anything that can read the process environment — /proc/<pid>/environ for the
// same user or root, `docker inspect`, a crash reporter, a child process that
// inherits it — and it outlives the moment it was needed. A file can be owned
// by the service user, mode 0400, and mounted from a secrets store: Docker and
// Kubernetes secrets and systemd's LoadCredential= all produce exactly that.
//
// So a file is refused when its group or other permission bits are set, and
// the environment variable, when it is used, is removed from this process's
// environment as soon as it has been read so that nothing started later
// inherits it. Unsetting cannot scrub the copy the kernel placed at the top of
// the stack when the process started — /proc/<pid>/environ still shows it —
// which is the reason the file is the recommendation rather than an
// equivalent.
//
// For the same reason the environment form can be refused outright: with
// RequireFiles set (the -require-secret-files flag, or ARTIO_REQUIRE_SECRET_FILES
// in the environment), a secret supplied only as NAME is a startup error that
// names NAME and asks for NAME_FILE. Without it the variable is still accepted,
// and the caller warns once per variable that it was.
package secretenv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// FileSuffix is appended to a variable's name to name the file that holds it.
const FileSuffix = "_FILE"

// MaxFileBytes bounds a secret file. A key or a token is tens of bytes; a
// file much larger than this is the wrong file.
const MaxFileBytes = 64 << 10

// ErrBoth means a secret was given twice, once in the environment and once as
// a file. Refused rather than resolved by precedence: the two disagreeing is
// a misconfiguration, and picking one silently is how the wrong key gets used.
var ErrBoth = errors.New("secretenv: set either the variable or its _FILE form, not both")

// ErrPermissions means a secret file is readable or writable by group or other.
var ErrPermissions = errors.New("secretenv: secret file is accessible to group or other")

// ErrEnvRefused means a secret was supplied as a plain environment variable
// while secret files are required.
var ErrEnvRefused = errors.New("secretenv: secret files are required, and this secret was supplied in the environment")

// RequireFilesEnv is the environment switch for strict mode, equivalent to the
// -require-secret-files flag. Artio Custody honours the same name.
const RequireFilesEnv = "ARTIO_REQUIRE_SECRET_FILES"

// RequireFilesFlag is the flag name, without its dash, every binary that reads
// a secret accepts.
const RequireFilesFlag = "require-secret-files"

// RequireFiles resolves strict mode: on when the flag is set, or when
// RequireFilesEnv holds a true value (1, t, true, yes, on). An unrecognisable
// value is an error rather than a silent "off": an operator who meant to turn
// it on should not find out from a breach that it was not.
func RequireFiles(env Env, flagValue bool) (bool, error) {
	v, ok := env.Lookup(RequireFilesEnv)
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		return flagValue, nil
	}
	switch strings.ToLower(v) {
	case "yes", "on":
		return true, nil
	case "no", "off":
		return flagValue, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean; use 1 or 0", RequireFilesEnv, v)
	}
	return flagValue || b, nil
}

// Env is where variables are read from and removed from. OS is the process
// environment; tests supply their own.
type Env interface {
	Lookup(name string) (string, bool)
	Unset(name string)
}

type osEnv struct{}

func (osEnv) Lookup(name string) (string, bool) { return os.LookupEnv(name) }
func (osEnv) Unset(name string)                 { _ = os.Unsetenv(name) }

// OS is the process environment.
var OS Env = osEnv{}

// Source says where a secret came from.
type Source string

const (
	Unset Source = ""
	File  Source = "file"
	Var   Source = "env"
)

// Load returns the secret called name: the contents of the file named by
// name+FileSuffix, or else the value of name. Surrounding whitespace is
// trimmed, so a file written with a trailing newline reads the same as one
// without. An unset secret returns a nil slice, Unset and no error; the caller
// decides whether that is fatal.
//
// When the value came from the environment, name is removed from env. The
// caller owns the returned bytes and should Clear them once used.
func Load(env Env, name string) ([]byte, Source, error) {
	path, fromFile := env.Lookup(name + FileSuffix)
	val, fromVar := env.Lookup(name)
	fromFile = fromFile && path != ""
	fromVar = fromVar && val != ""
	switch {
	case fromFile && fromVar:
		return nil, Unset, fmt.Errorf("%w: %s and %s%s", ErrBoth, name, name, FileSuffix)
	case fromFile:
		b, err := ReadFile(path)
		if err != nil {
			return nil, Unset, fmt.Errorf("%s%s: %w", name, FileSuffix, err)
		}
		return b, File, nil
	case fromVar:
		env.Unset(name)
		return bytes.TrimSpace([]byte(val)), Var, nil
	}
	return nil, Unset, nil
}

// LoadStrict is Load with the environment form optionally refused. With
// requireFiles set, a secret given only as the variable name is an error
// naming it and asking for name+FileSuffix; the variable is still removed from
// env, so a refused secret does not linger either. Both forms set is refused
// in either mode, as Load refuses it.
func LoadStrict(env Env, name string, requireFiles bool) ([]byte, Source, error) {
	if requireFiles {
		path, fromFile := env.Lookup(name + FileSuffix)
		val, fromVar := env.Lookup(name)
		if fromVar && val != "" && !(fromFile && path != "") {
			env.Unset(name)
			return nil, Unset, fmt.Errorf("%w: %s is set; put the secret in a file owned by the "+
				"service user (mode 0400) and set %s%s to its path instead",
				ErrEnvRefused, name, name, FileSuffix)
		}
	}
	return Load(env, name)
}

// EnvWarning is the warning for a secret read from the variable name. It
// names the variable, never the value.
func EnvWarning(name string) string {
	return fmt.Sprintf("%s was read from the environment, where anything that can read this "+
		"process's environment can read it too; set %s%s naming an owner-only file instead "+
		"(-%s or %s=1 refuses the environment form)",
		name, name, FileSuffix, RequireFilesFlag, RequireFilesEnv)
}

// Warnings remembers which variables have been warned about, so each is
// warned about once per process however many times it is read.
type Warnings struct{ seen sync.Map }

// First reports whether name has not been seen before, and marks it seen.
func (w *Warnings) First(name string) bool {
	_, seen := w.seen.LoadOrStore(name, true)
	return !seen
}

// ReadFile reads a secret file, refusing one that is not a regular file or
// whose permissions let anyone but its owner read or write it. Symbolic links
// are followed, because that is how Kubernetes mounts a secret; the mode
// checked is the target's.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("secretenv: %s is not a regular file", path)
	}
	// Windows has no meaningful mode bits; the check is for the hosts this
	// runs on in production.
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("%w: %s is mode %04o; make it 0400 or 0600 and owned by "+
			"the service user (Kubernetes: defaultMode 0400; Docker Compose secrets: "+
			"mode 0400; systemd LoadCredential= already does this)", ErrPermissions, path, perm)
	}
	if fi.Size() > MaxFileBytes {
		return nil, fmt.Errorf("secretenv: %s is %d bytes, more than a secret should be", path, fi.Size())
	}
	buf := make([]byte, 0, fi.Size()+1)
	b, err := readAll(f, buf)
	if err != nil {
		Clear(b)
		return nil, err
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) != len(b) {
		// Copy rather than re-slice, so the bytes outside the trimmed range
		// are cleared with the rest rather than left behind in the buffer.
		out := append([]byte(nil), trimmed...)
		Clear(b)
		return out, nil
	}
	return b, nil
}

// readAll reads into buf without the doubling growth of io.ReadAll, which
// would leave copies of the secret in the abandoned backing arrays.
func readAll(r io.Reader, buf []byte) ([]byte, error) {
	for {
		if len(buf) == cap(buf) {
			if len(buf) >= MaxFileBytes {
				return buf, fmt.Errorf("secretenv: secret file grew past %d bytes", MaxFileBytes)
			}
			grown := make([]byte, len(buf), 2*cap(buf)+512)
			copy(grown, buf)
			Clear(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// Clear overwrites b with zeros.
func Clear(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
