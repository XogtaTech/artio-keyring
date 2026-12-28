package remains

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/xogtatech/artio-keyring/core/shardidx"
)

// A disk that had a copy has to answer, whatever its server is called or does meanwhile: a
// failover makes a primary of a standby, and an address or a host's name can go to another
// machine. So each has a name of its own, made once and kept beside what it is of.
//
// Whoever copies the one copies the other. So the name also says which file on the disk it was
// written to, and in a copy that is another one: there it does not count, and a new one is
// made. An image of a whole disk is the exception, and has the same name.

// serverName is where a server's name is kept, in its data directory. pg_basebackup and
// pg_rewind leave out what begins like this.
const serverName = "pgsql_tmp.artio-keyring-name"

// OwnName reads the name that is kept in a file, or makes one.
func OwnName(file string) (string, error) {
	if name, err := NameThere(file); err != nil || name != "" {
		return name, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	name := hex.EncodeToString(id)
	// Whoever serves the file may be another account than the one that built it. The name is
	// no secret.
	f, err := os.CreateTemp(dirOf(file), serverName+".new-*")
	if err != nil {
		return "", fmt.Errorf("remains: keeping the name of what is there: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	at, err := f.Stat()
	if err == nil {
		_, err = fmt.Fprintf(f, "%s %s\n", name, inode(at))
	}
	if err == nil {
		err = f.Chmod(0o644) // #nosec G302 -- as above
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), file) // which stays the same file
	}
	if err != nil {
		return "", fmt.Errorf("remains: keeping the name of what is there: %w", err)
	}
	return name, nil
}

// isName is whether that is a name as OwnName makes one. What another account can write goes into no path and no message before.
func isName(name string) bool { return len(name) == 16 && strings.Trim(name, "0123456789abcdef") == "" }

// NameThere is the name that is kept in a file, and none where there is no such file, or one that came from elsewhere.
func NameThere(file string) (string, error) {
	raw, err := readPlain(file)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("remains: reading the name of what is there: %w", err)
	}
	if name, on, ok := strings.Cut(strings.TrimSpace(string(raw)), " "); ok && isName(name) {
		at, err := os.Stat(file)
		if err != nil {
			return "", err
		}
		if on == inode(at) {
			return name, nil
		}
	}
	return "", nil
}

// readPlain reads a small file, and nothing else that may be under that name.
func readPlain(file string) ([]byte, error) {
	f, _, err := shardidx.OpenPlain(file, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 4096))
}

func dirOf(file string) string {
	if i := strings.LastIndexByte(file, '/'); i >= 0 {
		return file[:i+1]
	}
	return "."
}

func inode(f os.FileInfo) string {
	if st, ok := f.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprint(st.Ino)
	}
	return "?"
}
