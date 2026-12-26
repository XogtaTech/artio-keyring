package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/core/hygiene"
	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/kms/set"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// The kinds of KEK, as a key set and the rows name them.
const (
	operational = "operational"
	restricted  = "restricted"
)

// kekEnv are the variables that hold a kind's KEKs in hex.
var kekEnv = map[string][2]string{
	operational: {OperationalKEKEnv, OperationalPriorKEKEnv},
	restricted:  {RestrictedKEKEnv, RestrictedPriorKEKEnv},
}

// setKEKs are the KEKs in a key set that a vault in role uses, opened by the KMS. A
// read-only vault asks for the operational ones alone.
func setKEKs(ctx context.Context, dir, vaultID string, role pgstore.Role) (op, res *subjectkey.Set, err error) {
	kinds := []string{operational}
	if role != pgstore.RoleReadOnly {
		kinds = append(kinds, restricted)
	}
	vault, keys, err := set.OpenCurrent(ctx, logger, dir, kinds...)
	if err != nil {
		return nil, nil, err
	}
	defer keys.Clear()
	if vault != vaultID {
		return nil, nil, fmt.Errorf("the key set in %s is of vault %s, and this database is vault %s", dir, vault, vaultID)
	}
	if op, err = kekSet(keys, operational); err != nil {
		return nil, nil, err
	}
	if role != pgstore.RoleReadOnly {
		res, err = kekSet(keys, restricted)
	}
	return op, res, err
}

func kekSet(keys set.Keys, kind string) (*subjectkey.Set, error) {
	var keks []*subjectkey.KEK
	for n, key := range keys {
		if n.Kind != kind {
			continue
		}
		k, err := subjectkey.NewKEK(key, n.Version, kind)
		if err != nil {
			return nil, err
		}
		keks = append(keks, k)
	}
	if len(keks) == 0 {
		return nil, fmt.Errorf("the key set has no %s KEK", kind)
	}
	return subjectkey.NewSet(keks...)
}

// hexNamed is the variable that gives this process a KEK in hex, or nothing.
func hexNamed(env secretenv.Env) string {
	for _, names := range kekEnv {
		for _, n := range names {
			for _, name := range []string{n, n + secretenv.FileSuffix} {
				if v, ok := env.Lookup(name); ok && strings.TrimSpace(v) != "" {
					return name
				}
			}
		}
	}
	return ""
}

// hexIsThere is an error while this process is told of a KEK in hex.
func hexIsThere(env secretenv.Env) error {
	if name := hexNamed(env); name != "" {
		return fmt.Errorf("%s is set, so the KEKs in hex are still in use or to be found. Destroy them, with every backup, and unset it", name)
	}
	return nil
}

// refuseHexBesideSet refuses KEKs in hex that a vault on a key set would ignore.
func refuseHexBesideSet(env secretenv.Env) error {
	if name := hexNamed(env); name != "" {
		return fmt.Errorf("%s is set beside -kek-set: this vault's KEKs come from one or the other", name)
	}
	return nil
}

// How long a question about the KEKs may take where somebody asks it: for a comparison with the
// hex files, and for -check-keks, which vouches for them and does nothing else.
const (
	askedTimeout = 2 * time.Minute
	vouchTimeout = 15 * time.Minute
)

// missingKEKTimeout is how long to look for rows whose KEK is not here: a start does not wait,
// and whoever asks for this alone does.
func missingKEKTimeout(vouch, match bool) time.Duration {
	switch {
	case vouch:
		return vouchTimeout
	case match:
		return askedTimeout
	}
	return 2 * time.Second
}

// unprovedKEKs is what a check did not find out, for whoever relies on it.
func unprovedKEKs(checks []pgstore.KEKCheck, unknown []string) error {
	var open []string
	for _, c := range checks {
		if c.LeftBehind {
			return fmt.Errorf("it is NOT PROVED that the %s KEK version %d is the right one: none of the %d rows tried under it opens. A rotation left them there, "+
				"because they did not open: they are damaged, or this is not the KEK that it was", c.Kind, c.Version, c.Rows)
		}
		if !c.Sampled {
			open = append(open, fmt.Sprintf("whether the %s KEK version %d opens the rows under it", c.Kind, c.Version))
		}
	}
	for _, kind := range unknown {
		open = append(open, fmt.Sprintf("whether rows need a KEK of the %s kind that is not here", kind))
	}
	if len(open) == 0 {
		return nil
	}
	return fmt.Errorf("it is NOT KNOWN, and could not be read in time: %s. After a rotation, end what keeps an old transaction open "+
		"(a pg_dump, for one), run VACUUM on subject and retained_copy, and ask again", strings.Join(open, "; "))
}

// finishKEKChecks goes on with what the start could not find out in time.
func finishKEKChecks(ctx context.Context, store *pgstore.Store, checks []pgstore.KEKCheck, unknown []string, onSet bool) {
	store.FinishKEKChecks(ctx, checks, unknown, 10*time.Minute, time.Minute, func(c pgstore.KEKCheck) {
		if !c.Wrong() {
			reportKEKChecks([]pgstore.KEKCheck{c})
			return
		}
		logger.Error("kek check: opens NONE of the rows sampled under this version, so it is not the KEK that wrapped them; "+
			"those people cannot be served. Put the right KEK in its place and start the vault again",
			"kind", c.Kind, "version", c.Version, "rows_tried", c.Rows, "rows_opened", c.Opened)
		if c.Kind == operational && c.Version == store.CurrentKEKVersion() {
			fatalf("the operational KEK version %d is the one in use, and nobody else may be put under it", c.Version)
		}
	}, func(missing []pgstore.MissingKEK) {
		if reportMissingKEKs(missing, nil, onSet) == nil {
			infof("every KEK that rows need is here, which was not known at the start")
		}
	})
}

// reportMissingKEKs says loudly which KEKs rows need and this vault was not given, and
// returns that as an error for whoever asked.
func reportMissingKEKs(missing []pgstore.MissingKEK, unknown []string, onSet bool) error {
	var lacks []string
	for _, m := range missing {
		rows := "rows"
		if m.Rows > 0 {
			rows = fmt.Sprintf("%d rows", m.Rows)
		}
		what, name := "the values of those subjects cannot be opened", OperationalPriorKEKEnv
		if m.Kind == restricted {
			what, name = "those retained copies cannot be opened, by an investigation or at all", RestrictedPriorKEKEnv
		}
		how := fmt.Sprintf("If that KEK still exists somewhere, add it as %d:<KEK> to the file that %s%s names, and start the vault again",
			m.Version, name, secretenv.FileSuffix)
		if onSet {
			how = "If that KEK still exists somewhere, keep it: a key set takes no KEK from outside. Going back to the hex files, " +
				"adding it there as a prior one and moving again does it, for as long as those files exist"
		}
		logger.Error("kek check: MISSING, rows are recorded under a KEK that this vault was not given: "+what+". "+how,
			"kind", m.Kind, "version", m.Version, "rows", m.Rows)
		lacks = append(lacks, fmt.Sprintf("%s under the %s KEK version %d", rows, m.Kind, m.Version))
	}
	for _, kind := range unknown {
		logger.Warn("kek check: NOT CHECKED, whether a row is under a KEK that is not here could not be read in time", "kind", kind)
	}
	var errs []error
	if len(lacks) > 0 {
		errs = append(errs, fmt.Errorf("this vault was not given every KEK that its rows need: %s", strings.Join(lacks, "; ")))
	}
	if len(unknown) > 0 {
		errs = append(errs, fmt.Errorf("it is NOT KNOWN whether rows need a KEK that is not here, which could not be read in time: %s", strings.Join(unknown, ", ")))
	}
	return errors.Join(errs...)
}

// reportKEKChecks says what is known of each KEK, by kind and version. A hex
// KEK file may be destroyed on the strength of these lines, so one that could
// not be checked is a warning.
func reportKEKChecks(checks []pgstore.KEKCheck) {
	for _, c := range checks {
		args := []any{"kind", c.Kind, "version", c.Version, "rows_tried", c.Rows, "rows_opened", c.Opened}
		switch {
		case !c.Sampled:
			logger.Warn("kek check: NOT CHECKED, the rows recorded under this version could not be sampled in time; "+
				"keep any other copy of this KEK until a start has checked it", args...)
		case c.LeftBehind:
			// NOT CHECKED is what key-custody looks for in the journal.
			logger.Error("kek check: NOT CHECKED, as none of the rows that are left under this version opens. A rotation left them there, "+
				"because they did not open: they are damaged, or this is not the KEK that it was. Those people cannot be served. Keep any other copy of this KEK", args...)
		case c.Opened < c.Rows:
			logger.Warn("kek check: opens SOME of the rows sampled under this version and not all of them; "+
				"the others are damaged or under another KEK of the same number: keep any other copy of this KEK", args...)
		case c.Rows == 0:
			logger.Info("kek check: no row is recorded under this version", args...)
		default:
			logger.Info("kek check: opens rows recorded under this version", args...)
		}
	}
}

// hexKEKs reads every KEK that is configured in hex.
func hexKEKs(env secretenv.Env, version int, kinds []string) (set.Keys, error) {
	keys := set.Keys{}
	for _, kind := range kinds {
		err := eachKEK(env, kekEnv[kind][0], kekEnv[kind][1], version, func(name string, raw []byte, version int) error {
			k, err := decodeKEK(name, raw)
			if err != nil {
				return err
			}
			n := set.Key{Kind: kind, Version: version}
			if keys[n] != nil {
				return fmt.Errorf("two %s KEKs claim version %d", kind, version)
			}
			keys[n] = k
			return nil
		})
		if err != nil {
			keys.Clear()
			return nil, err
		}
	}
	return keys, nil
}

// matchHexKEKs proves that a key set opens to the KEKs that are configured in hex: the
// same versions, no more and no fewer, with the same keys, on top of checks that found
// every row they sampled opening. The hex files are destroyed on it. That a daemon runs
// says what its files held when it started, and not what they hold now.
func matchHexKEKs(ctx context.Context, env secretenv.Env, dir string, role pgstore.Role, version int, checks []pgstore.KEKCheck, out io.Writer) error {
	for _, c := range checks {
		if !c.Sampled || c.Opened < c.Rows {
			return fmt.Errorf("the %s KEK version %d is not proved by the rows under it (%d of %d opened)", c.Kind, c.Version, c.Opened, c.Rows)
		}
	}
	kinds := []string{operational}
	if role != pgstore.RoleReadOnly {
		kinds = append(kinds, restricted)
	}
	plain, err := hexKEKs(env, version, kinds)
	if err != nil {
		return err
	}
	defer plain.Clear()
	_, sealed, err := set.OpenCurrent(ctx, logger, dir, kinds...)
	if err != nil {
		return err
	}
	defer sealed.Clear()
	versions, err := sameKEKs(plain, sealed)
	if err != nil {
		return err
	}
	for _, kind := range kinds {
		slices.Sort(versions[kind])
		if _, err := fmt.Fprintf(out, "%s: %d wrapped, each the same key as its hex file: versions %v\n", kind, len(versions[kind]), versions[kind]); err != nil {
			return err
		}
	}
	return nil
}

// sameKEKs compares, and returns the versions of each kind.
func sameKEKs(plain, sealed set.Keys) (map[string][]int, error) {
	versions := map[string][]int{}
	for n, p := range plain {
		s := sealed[n]
		if s == nil {
			return nil, fmt.Errorf("the hex files hold the %s KEK version %d, and the key set does not", n.Kind, n.Version)
		}
		if subtle.ConstantTimeCompare(p, s) != 1 {
			return nil, fmt.Errorf("the %s KEK version %d in the key set is not the one in the hex file", n.Kind, n.Version)
		}
		versions[n.Kind] = append(versions[n.Kind], n.Version)
	}
	for n := range sealed {
		if plain[n] == nil {
			return nil, fmt.Errorf("the key set holds the %s KEK version %d, and no hex file does", n.Kind, n.Version)
		}
	}
	return versions, nil
}

// keySetCommand is "artio-keyringd key-set ...", which makes and changes the key set a
// vault runs on, and signs for an approver (kms/set).
func keySetCommand(ctx context.Context, args []string) error {
	// On an approver's machine there may be no memory protection to have. What it holds
	// for a moment is the approver's own key.
	unprotected := len(args) > 0 && strings.HasPrefix(args[0], "approve")
	kekVersion := 1
	c := set.Command{
		Program: "artio-keyringd key-set", Kinds: []string{operational, restricted}, Log: logger,
		PlainIs: "the hex files they came from", PlainThere: func() error { return hexIsThere(processEnv{}) },
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Flags: func(fs *flag.FlagSet) {
			fs.IntVar(&kekVersion, "kek-version", 1, "with init, the version of the KEK in "+OperationalKEKEnv+secretenv.FileSuffix)
			fs.BoolVar(&unprotected, "dev-allow-unprotected-memory", unprotected, "run without the memory protections; for a development machine")
		},
		Before: func() error { _, err := hygiene.MustApply(unprotected); return err },
		New: func(string) ([]byte, error) {
			k := make([]byte, subjectkey.DEKBytes)
			_, err := rand.Read(k)
			return k, err
		},
		Needed: func(ctx context.Context, n set.Key, _ []byte) (bool, error) {
			db, err := vaultDatabase(ctx)
			if err != nil {
				return true, err
			}
			defer db.pool.Close()
			return pgstore.RowsUnderKEK(ctx, db.pool, n.Kind, n.Version)
		},
		Plain: func(ctx context.Context) (string, set.Keys, error) {
			db, err := vaultDatabase(ctx)
			if err != nil {
				return "", nil, err
			}
			defer db.pool.Close()
			id, err := pgstore.VaultID(ctx, db.pool)
			if err != nil {
				return "", nil, err
			}
			keys, err := hexKEKs(processEnv{}, kekVersion, []string{operational, restricted})
			return id, keys, err
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 2*wrapped.StartTimeout)
	defer cancel()
	return c.Run(ctx, args)
}

// vaultDatabase is this vault's, for a command that asks it something: which vault it is,
// or what its rows need.
func vaultDatabase(ctx context.Context) (*database, error) {
	dsn, err := secretString(processEnv{}, DSNEnv)
	if err != nil {
		return nil, err
	}
	if dsn == "" {
		return nil, fmt.Errorf("%s%s is required: this asks the vault's database", DSNEnv, secretenv.FileSuffix)
	}
	return openDatabase(ctx, dsn)
}

// decodeKEK decodes a hex KEK.
func decodeKEK(name string, raw []byte) ([]byte, error) {
	if bytes.HasPrefix(raw, []byte(wrapped.Prefix)) {
		return nil, fmt.Errorf("%s holds a wrapped KEK: give the vault its key set with -kek-set", name)
	}
	key := make([]byte, hex.DecodedLen(len(raw)))
	if n, err := hex.Decode(key, raw); err != nil {
		secretenv.Clear(key)
		return nil, fmt.Errorf("%s is not hex: %w", name, err)
	} else if n != subjectkey.DEKBytes {
		secretenv.Clear(key)
		return nil, errors.New(name + " is not a KEK of 32 bytes")
	}
	return key, nil
}
