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
	owner := fs.String("owner-dsn-file", "", "a file with the DSN of this host's database for the login that owns the vault's tables, which is the daemon's: every table is read and written with its rights, and none with the superuser's")
	primary := fs.String("primary-dsn-file", "", "a file with the DSN of the primary's database, for the login that may answer; read on the standby's host only")
	o.Notes = remains.NotesDir
	fs.StringVar((*string)(&o.Notes), "index-notes", string(o.Notes),
		"the place on this host where a daemon notes an index file that the vault does not know of. The daemon's -index-notes has to be the same")
	fs.StringVar(&o.Settings, "settings", "/run/artio-keyring-clean/postgresql.conf",
		"the file through which the log is let go while this runs: Postgres's configuration has to have include_if_exists with it. Under /run, so that a restart of the host takes it away")
	fs.IntVar(&o.Workers, "workers", max(runtime.NumCPU()/2, 1), "how many files are searched at once")
	fs.DurationVar(&o.Readers, "wait-readers", 10*time.Minute, "how long to wait for a transaction that can still see what was erased")
	fs.DurationVar(&o.Log, "log-for", 10*time.Minute, "how long to go through old files of the log; the next run goes on")
	fs.DurationVar(&o.Pages, "pages-for", 2*time.Hour, "how long to go over the tables' pages; the next run goes on. A page with a row that somebody holds is given up after a minute, or after this if it is less. The first run goes over all of them, later ones over those that changed")
	fs.DurationVar(&o.Others, "wait-others", 5*time.Minute, "on the primary's host, how long to wait until this is at work on the standby's host")
	fs.DurationVar(&o.Idle, "wait-run", 2*time.Hour, "on a standby's host, how long to wait for the run to begin")
	forget := fs.String("forget", "", "say that a place that had a copy is no more, and end: server:<name> when that server is lost for good or was made anew, index:<name> when that index file is deleted. On the primary's host, with -by; the evidence that relies on it says so")
	by := fs.String("by", "", "with -forget, who says so")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dsnIn := func(name, file string) (string, error) {
		dsn, err := secretenv.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		return string(dsn), nil
	}
	o.Owner = func() (string, error) { return dsnIn("-owner-dsn-file", *owner) }
	if *owner == "" {
		return errors.New("clean needs -owner-dsn-file")
	}
	if *forget != "" {
		dsn, err := o.Owner()
		if err != nil {
			return err
		}
		if err := remains.Forget(context.Background(), dsn, *forget, *by); err != nil {
			return err
		}
		logger.Warn("no run asks for it any more, and the evidence that relies on it says so", "place", *forget, "by", *by)
		return nil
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
		return dsnIn("-primary-dsn-file", *primary)
	}
	// A cut in the middle takes the settings for the log back as well.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return remains.Run(ctx, logger, o)
}
