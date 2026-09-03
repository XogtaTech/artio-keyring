// keyvaultd serves per-subject data encryption keys and destroys them on
// request.
//
// The two KEKs come from the environment and never from a flag: a flag is in
// the process list and in the shell history of whoever started it. In a real
// deployment they come from an HSM partition or a secrets manager, and the two
// have different custodians — that separation is the point of there being two.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/keyring/core/hygiene"
	"github.com/xogtatech/keyring/core/pgschema"
	"github.com/xogtatech/keyring/core/subjectkey"
	"github.com/xogtatech/keyring/keyvault/api"
	"github.com/xogtatech/keyring/keyvault/pgstore"
)

const (
	// The operational KEK wraps the keys the estate uses nightly.
	OperationalKEKEnv = "KEYRING_KEK"

	// The restricted KEK wraps copies retained past an erasure under a
	// retention obligation. Different custodians, different blast radius.
	RestrictedKEKEnv = "KEYRING_KEK_RESTRICTED"

	// The prior versions each set can still unwrap with, as version:hex pairs.
	// A rotation needs them: until every row has moved, some are under a key
	// that is no longer current.
	OperationalPriorKEKEnv = "KEYRING_KEK_PRIOR"
	RestrictedPriorKEKEnv  = "KEYRING_KEK_RESTRICTED_PRIOR"

	// The credential for endpoints that expose or alter identity.
	RestrictedCapabilityEnv = "KEYRING_RESTRICTED_CAPABILITY"

	DSNEnv = "KEYRING_DSN"

	// AckEnvName is named here only so the flag's help text can mention it.
	AckEnvName = "KEYRING_ACCEPT_UNREPLICATED_KEYS"
)

func main() {
	addr := flag.String("addr", ":18090", "listen address")
	indexPath := flag.String("index", "",
		"path to the mapped resolve index; empty keeps every subject in the heap")
	buildIndex := flag.Bool("build-index", false,
		"write the mapped index from the database and exit")
	devUnprotected := flag.Bool("dev-allow-unprotected-memory", false,
		"start without the memory protections; for a development machine that "+
			"cannot apply them, never for a deployment holding real keys")
	kekVersion := flag.Int("kek-version", 1,
		"which KEK version the environment holds; recorded on every key wrapped")
	migrate := flag.Bool("migrate", false, "apply the schema and exit")
	classSpec := flag.String("retention-classes", "aml:2555,audit-7y:2555,kyc:1825",
		"retention classes as name:days, comma separated; the obligations are the "+
			"estate's, and an attestation is only as truthful as the schedule it was given")
	skipRepGate := flag.String("skip-replication-gate", "",
		"reason for minting without a synchronous standby; additionally requires "+
			AckEnvName+" and is time-boxed by -skip-replication-gate-for")
	skipFor := flag.Duration("skip-replication-gate-for", time.Hour,
		"how long the skip lasts before minting pauses again (max 12h)")
	flag.Parse()

	dsn := strings.TrimSpace(os.Getenv(DSNEnv))
	if dsn == "" {
		log.Fatalf("%s is required", DSNEnv)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatalf("connecting: %v", err)
	}
	defer pool.Close()

	if *migrate {
		if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
			log.Fatalf("applying schema: %v", err)
		}
		log.Print("schema applied")
		return
	}

	// Before either KEK is read, and before any request can put a plaintext
	// value in this process's memory. Custody applies the same three
	// protections in every service that holds key material; this vault now
	// holds more than that — under the data-in endpoints it holds the values
	// themselves for the length of a request — so it applies them too.
	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		log.Fatalf("memory hygiene: %v", err)
	}
	log.Printf("memory hygiene: %s", report)

	op, err := kekSetFrom(OperationalKEKEnv, OperationalPriorKEKEnv, *kekVersion, "operational")
	if err != nil {
		log.Fatal(err)
	}
	restricted, err := kekSetFrom(RestrictedKEKEnv, RestrictedPriorKEKEnv, *kekVersion, "restricted")
	if err != nil {
		log.Fatal(err)
	}

	classes, err := pgstore.ParseClasses(*classSpec)
	if err != nil {
		log.Fatalf("-retention-classes: %v", err)
	}

	store, err := pgstore.New(pgstore.Options{
		Pool: pool, Operational: op, Restricted: restricted, Classes: classes,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Whether the gate may be skipped is the database's decision, not the
	// command line's: it depends on whether this vault has ever minted with a
	// standby in sync, which no flag can un-say.
	if *skipRepGate != "" {
		if err := store.AuthoriseSkip(ctx, *skipRepGate,
			os.Getenv(pgstore.AckEnv), *skipFor); err != nil {
			log.Fatalf("%v", err)
		}
	}

	// Report replication at startup rather than only at the first mint, so an
	// operator learns about a missing standby when they deploy and not at 2am
	// when the nightly load stops.
	if status, err := store.ReplicationStatus(ctx); err != nil {
		log.Printf("warning: could not read replication status: %v", err)
	} else if status.Enforcing() {
		log.Printf("replication: %s", status.Explain())
	} else if *skipRepGate != "" {
		until := time.Now().Add(*skipFor)
		log.Printf("WARNING: minting without a synchronous standby until %s, because: %s",
			until.Format(time.RFC3339), *skipRepGate)
		log.Printf("WARNING: keys minted in this window are recorded as unreplicated " +
			"and may not survive a failover")
		log.Printf("replication: %s", status.Explain())

		// Loud, and repeatedly. A warning printed once at startup is a warning
		// nobody sees on day three of an outage.
		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if remaining := time.Until(until); remaining > 0 {
						log.Printf("WARNING: still minting unreplicated; %s left of the window",
							remaining.Round(time.Minute))
					} else {
						log.Printf("the unreplicated window has closed; minting is paused " +
							"until a standby returns")
						return
					}
				}
			}
		}()
	} else {
		log.Printf("minting is PAUSED until a standby returns: %s", status.Explain())
	}

	if gs, err := store.GateState(ctx); err == nil && gs.HasEverEnforced {
		log.Printf("this vault has minted under synchronous replication since %s; "+
			"the gate can no longer be skipped here", gs.FirstEnforcedAt.Format(time.RFC3339))
	}

	// What this vault is allowed to do, asked of the database rather than
	// configured. Encryption mints and needs the primary; decryption only
	// resolves, which is what a standby is for.
	role, err := store.DetectRole(ctx)
	if err != nil {
		log.Printf("warning: could not determine this vault's role: %v", err)
	}
	if role == pgstore.RoleReadOnly {
		log.Print("role: READ-ONLY — serving a standby. Keys already issued can be " +
			"resolved; minting, erasure, linking and purging must go to the primary")
	}

	// Rebuild the resolve index before serving. A full scan, which is what
	// makes it complete enough to be trusted to say a subject is absent.
	start := time.Now()
	if *buildIndex {
		if *indexPath == "" {
			log.Fatal("-build-index needs -index to say where to write it")
		}
		started := time.Now()
		n, err := store.BuildIndex(ctx, *indexPath)
		if err != nil {
			log.Fatalf("building index: %v", err)
		}
		fi, _ := os.Stat(*indexPath)
		var size int64
		if fi != nil {
			size = fi.Size()
		}
		log.Printf("index built: %d subjects, %.1f MB, in %s",
			n, float64(size)/(1<<20), time.Since(started).Round(time.Millisecond))
		return
	}

	store.UseMappedIndex(*indexPath)
	if err := store.LoadIndex(ctx); err != nil {
		log.Fatalf("loading the resolve index: %v", err)
	}
	live, erased, _, _ := store.IndexStats()
	log.Printf("resolve index: %d live, %d erased, loaded in %s",
		live, erased, time.Since(start).Round(time.Millisecond))

	// Keep this process's index in step with erasures made by other vault
	// processes. Without it a second process would go on serving keys for
	// people this one has erased — and attested to erasing.
	go func() {
		if err := store.Listen(ctx, log.Default()); err != nil {
			log.Printf("listener stopped: %v", err)
		}
	}()

	cap := os.Getenv(RestrictedCapabilityEnv)
	if cap == "" {
		log.Print("restricted access is disabled: /v1/link is closed on this deployment")
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: api.Routes(api.Options{
			Store: store, RestrictedCapability: cap,
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	log.Printf("keyring keyvault on %s (KEK version %d, retention classes %s)",
		*addr, *kekVersion, *classSpec)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	log.Print("stopped")
}

func kekFrom(env string, version int, label string) (*subjectkey.KEK, error) {
	raw := strings.TrimSpace(os.Getenv(env))
	if raw == "" {
		return nil, fmt.Errorf("%s is required: a KEK generated at boot would "+
			"make every key written by the previous process unreadable", env)
	}
	return parseKEK(env, raw, version, label)
}

func parseKEK(env, raw string, version int, label string) (*subjectkey.KEK, error) {
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not hex: %w", env, err)
	}
	k, err := subjectkey.NewKEK(key, version, label)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", env, err)
	}
	return k, nil
}

// kekSetFrom builds the set of keys this vault can unwrap with.
//
// The current key comes from env at the declared version. Older versions come
// from priorEnv as a comma-separated list of version:hex, and exist so a
// rotation can run while the vault serves: rows not yet re-wrapped are still
// under a previous key, and a vault started without it would report them
// unreadable rather than merely unopened.
//
//	KEYRING_KEK_PRIOR="1:9f3a...,2:c40b..."
//
// Retiring a key means removing it from that list, and it is the last step of a
// rotation rather than the first: while any row still records a version, the
// key for it has to be here.
func kekSetFrom(env, priorEnv string, version int, label string) (*subjectkey.Set, error) {
	current, err := kekFrom(env, version, label)
	if err != nil {
		return nil, err
	}
	keks := []*subjectkey.KEK{current}

	for _, entry := range strings.Split(os.Getenv(priorEnv), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		number, hexKey, found := strings.Cut(entry, ":")
		if !found {
			return nil, fmt.Errorf(
				"%s: each entry is version:hex, got %q", priorEnv, entry)
		}
		priorVersion, err := strconv.Atoi(strings.TrimSpace(number))
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a version number", priorEnv, number)
		}
		prior, err := parseKEK(priorEnv, strings.TrimSpace(hexKey), priorVersion, label)
		if err != nil {
			return nil, err
		}
		keks = append(keks, prior)
	}
	return subjectkey.NewSet(keks...)
}
