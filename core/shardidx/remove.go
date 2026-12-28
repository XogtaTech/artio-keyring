package shardidx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrInUse is that a process has the file open.
var ErrInUse = errors.New("shardidx: a process has the file open")

// errLink is that a name is a symbolic link.
var errLink = errors.New("is a link, and not a file")

// OpenPlain opens a file that is there, and nothing else that the name may be: no link is followed,
// and a pipe does not make it wait. The directory of an index file belongs to the account that
// serves it, and a build may run as root. So whoever has that account can put anything under these
// names, and must not have root write to a file of their choice.
func OpenPlain(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag|plain, 0) // #nosec G304 -- an index file, or one beside it
	if err != nil {
		if at, e := os.Lstat(path); e == nil && at.Mode()&fs.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("shardidx: %s %w", path, errLink)
		}
		return nil, nil, fmt.Errorf("shardidx: open: %w", err)
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is no file, but %s", path, fi.Mode().Type())
	}
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("shardidx: %w", err)
	}
	return f, fi, nil
}

// ErrNoIndex is that a file has something in it, and is no index.
var ErrNoIndex = errors.New("is no index file")

// Replaceable is that nothing but an index is lost with what is at path: it begins as an index of any version does, or has
// nothing in it, or is not there. Whoever is about to overwrite a file because somebody has given its name asks this first,
// as that name can be a wrong one. A file of zeros has nothing in it: Remove was cut off between the zeros and its end.
func Replaceable(path string) error {
	f, _, err := OpenPlain(path, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	b := make([]byte, 1<<20)
	for first := true; ; first = false {
		n, err := io.ReadFull(f, b)
		switch {
		case first && bytes.HasPrefix(b[:n], magicPrefix[:]):
			return nil
		case len(bytes.Trim(b[:n], "\x00")) > 0:
			return fmt.Errorf("shardidx: %s %w", path, ErrNoIndex)
		case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
			return nil
		case err != nil:
			return fmt.Errorf("shardidx: %w", err)
		}
	}
}

// Overwritten, when a test sets it, is given each file between the zeros and its end.
var Overwritten func(path string, f *os.File)

// Remove overwrites a file with zeros, has that on the disk, and only then removes it: an index,
// and each file that a build makes on the way, has everybody's wrapped key, and a file that is
// only removed leaves its blocks as they are. One that somebody has open stays as it is, with
// ErrInUse. One that is not there is none. Of a symbolic link the link alone is removed. A file with
// another name besides is refused: it would be overwritten under that too, whatever it is there.
//
// Its beginning goes last, in one piece that a disk writes at once, when the rest is zeros on the disk. So a file whose removal
// was cut off still looks like what it was, or has nothing in it any more (Replaceable).
//
// What the disk makes of it is its own affair: an SSD, or a file system that copies on write, puts
// the zeros elsewhere and keeps the old blocks until it needs them.
func Remove(path string) error {
	f, fi, err := OpenPlain(path, os.O_RDWR)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if errors.Is(err, errLink) {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("shardidx: removing a link: %w", err)
		}
		return SyncDir(path)
	} else if err != nil {
		return err
	}
	defer f.Close()
	if n := links(fi); n > 1 {
		return fmt.Errorf("shardidx: %s has %d names (hard links), and is not overwritten: find the others with find -samefile, and remove them first", path, n)
	}
	if err := alone(f); err != nil {
		return err
	}
	zeros := make([]byte, 1<<20)
	const first = 4096
	for at := int64(first); at < fi.Size(); at += int64(len(zeros)) {
		if _, err := f.WriteAt(zeros[:min(int64(len(zeros)), fi.Size()-at)], at); err != nil {
			return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
	}
	if _, err := f.WriteAt(zeros[:min(first, fi.Size())], 0); err != nil {
		return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
	}
	if Overwritten != nil {
		Overwritten(path, f)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("shardidx: removing %s: %w", path, err)
	}
	return SyncDir(path)
}

// SyncDir has the names in the directory of a file on the disk.
func SyncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("shardidx: the directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("shardidx: the directory: %w", err)
	}
	return nil
}
