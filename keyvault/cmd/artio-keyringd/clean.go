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
	"strings"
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
	fs.DurationVar(&o.Pages, "pages-for", 2*time.Hour, "how long to go over the tables' pages; the next run goes on. The first run goes over all of them, later ones over those that changed")
	fs.DurationVar(&o.Others, "wait-others", 5*time.Minute, "on the primary's host, how long to wait until this is at work on every standby's host")
	fs.DurationVar(&o.Idle, "wait-run", 2*time.Hour, "on a standby's host, how long to wait for the run to begin")
	forget := fs.String("forget", "", "say that a place that had a copy is no more, and end: server:<name> when that server's disk is destroyed or made anew, index:<name> when that index file is deleted. On the primary's host, with -by; the evidence that relies on it says so")
	elsewhere := fs.String("elsewhere", "", "say of a replication slot that it feeds a place of its own, such as an archive of the log, which the evidence then does not cover, and end. On the primary's host, with -by")
	withdraw := fs.String("withdraw", "", "take back what was said of a slot with -elsewhere, and end. With -by")
	by := fs.String("by", "", "who says so")
	confirm := fs.String("confirm", "", "with -elsewhere, the slot's name once more, where a standby may be behind it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for what, name := range map[string]string{"forgotten": *forget, "elsewhere": *elsewhere, "withdrawn": *withdraw} {
		if name == "" {
			continue
		}
		if o.Local == "" {
			return errors.New("that needs -local, the vault's database on the primary's host")
		}
		if what == "forgotten" && !strings.HasPrefix(name, "server:") && !strings.HasPrefix(name, "index:") {
			return errors.New("-forget is server:<name> or index:<name>")
		}
		if err := remains.Say(context.Background(), o.Local, remains.Word{What: what, Name: name, By: *by, Confirm: *confirm}); err != nil {
			return err
		}
		logger.Warn("written down, and in the evidence that relies on it", "said", what, "of", name, "by", *by)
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
