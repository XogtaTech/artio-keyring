//go:build !unix

package kms

import "io/fs"

func ofGroup(fs.FileInfo, int) bool { return false }

func ofRoot(fs.FileInfo) bool { return false }
