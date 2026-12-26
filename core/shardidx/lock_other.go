//go:build !linux && !darwin

package shardidx

import "os"

func share(*os.File) bool { return true }

func alone(*os.File) error { return nil }

// TryLock does nothing here: there are no such locks.
func TryLock(*os.File) (bool, error) { return true, nil }
