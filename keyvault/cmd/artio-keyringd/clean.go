package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
)

// exitPending is how clean ends when it did its work and an erasure is still not proved to be
// gone from the live store: a standby that is away, for example. The next run tries again.
const exitPending = 3

// cleanCommand is "artio-keyringd clean": it removes what is left of erased keys in Postgres's
// own files and log, on both hosts of a vault, and writes the evidence. It runs on each of the
// two, as the account that Postgres runs as, and finds out by itself which part is its own. It
// holds no KEK and needs none.
func cleanCommand(args []string) error {
	fs := flag.NewFlagSet("clean", flag.ExitOnError)
	o := remains.Options{}
	fs.StringVar(&o.DataDir, "data-dir", "", "this host's Postgres data directory")
	fs.StringVar(&o.Local, "local", "", "this host's database over its socket, as Postgres's own superuser: \"host=/var/run/postgresql port=5432 dbname=keyring\"")
	primary := fs.String("primary-dsn-file", "", "a file with the DSN of the primary's database, for the login that may answer; read on the standby's host only")
	fs.StringVar(&o.Settings, "settings", "/run/artio-keyring-clean/postgresql.conf",
		"the file through which the log is let go while this runs: Postgres's configuration has to have include_if_exists with it. Under /run, so that a restart of the host takes it away")
	fs.IntVar(&o.Workers, "workers", max(runtime.NumCPU()/2, 1), "how many files are searched at once")
	fs.DurationVar(&o.Readers, "wait-readers", 10*time.Minute, "how long to wait for a transaction that can still see what was erased")
	fs.DurationVar(&o.Log, "log-for", 10*time.Minute, "how long to go through old files of the log; the next run goes on")
	fs.DurationVar(&o.Whole, "whole-for", 30*time.Minute, "how long to overwrite what was erased before this release, until that is done once; the next run goes on")
	fs.DurationVar(&o.Idle, "wait-run", 2*time.Hour, "on the standby's host, how long to wait for the run to begin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if o.DataDir == "" || o.Local == "" || fs.NArg() > 0 {
		return errors.New("clean needs -data-dir and -local")
	}
	dir, err := filepath.EvalSymlinks(o.DataDir)
	if err != nil {
		return fmt.Errorf("the data directory: %w", err)
	}
	o.DataDir = dir
	o.Primary = func() (string, error) {
		if *primary == "" {
			return "", errors.New("this host's database is the standby, and that needs -primary-dsn-file, to answer")
		}
		dsn, err := secretenv.ReadFile(*primary)
		if err != nil {
			return "", fmt.Errorf("-primary-dsn-file: %w", err)
		}
		return string(dsn), nil
	}
	// A cut in the middle takes the settings for the log back as well.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return remains.Run(ctx, logger, o)
}
