package shardidx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrInUse is that a process has the file open.
var ErrInUse = errors.New("shardidx: a process has the file open")

// Remove overwrites a file with zeros, has that on the disk, and only then removes it: an index,
// and each file that a build makes on the way, has everybody's wrapped key, and a file that is
// only removed leaves its blocks as they are. One that somebody has open stays as it is, with
// ErrInUse. One that is not there is none.
//
// What the disk makes of it is its own affair: an SSD, or a file system that copies on write, puts
// the zeros elsewhere and keeps the old blocks until it needs them.
func Remove(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- an index file, or one beside it that a build has left
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("shardidx: opening a file to overwrite it: %w", err)
	}
	defer f.Close()
	if err := alone(f); err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("shardidx: stat: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("shardidx: %s is no file", path)
	}
	zeros := make([]byte, 1<<20)
	for at := int64(0); at < fi.Size(); at += int64(len(zeros)) {
		if _, err := f.WriteAt(zeros[:min(int64(len(zeros)), fi.Size()-at)], at); err != nil {
			return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("shardidx: overwriting %s: %w", path, err)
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
