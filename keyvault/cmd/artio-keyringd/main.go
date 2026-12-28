// artio-keyringd serves per-subject data encryption keys and destroys them on
// request.
//
// The two KEKs never come from a flag: a flag is in the process list and in
// the shell history of whoever started it. Each is read from a file named by
// NAME_FILE — owner-only, as a Docker or Kubernetes secret or a systemd
// credential provides it. The plain variable NAME is refused by default; with
// -allow-env-secrets (or ARTIO_ALLOW_ENV_SECRETS=1) it is accepted, removed
// from the environment and warned about once. -require-secret-files (or
// ARTIO_REQUIRE_SECRET_FILES=1) restates the default and, set with the opt-in,
// wins. PGPASSWORD, which the Postgres driver reads for itself, is beyond this
// check: put the password in the DSN's file instead. The two KEKs have
// different custodians; that separation is the point of there being two.
//
// With -kek-set there are no such files: the KEKs are in a key set, as ciphertext that
// a KMS opens once, at start (custody.go, docs/adr/0003). "artio-keyringd key-set"
// makes and changes one.
//
// SIGHUP re-reads the DSN file and moves to the database it names, for a
// failover: the KEKs stay in memory, so nothing that holds them is asked again.
//
// A read-only vault — one whose database is a standby — loads the operational
// KEK only. It resolves keys and never retains or investigates, so it has no
// use for the restricted KEK, and it refuses to start if one is supplied.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xogtatech/artio-ingest/artio-obs"
	"github.com/xogtatech/artio-keyring/core/hygiene"
	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/api"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/keyvault/remains"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
	"github.com/xogtatech/artio-keyring/keyvault/revealstate"
	"github.com/xogtatech/artio-keyring/kms/set"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// version is set at link time, as the estate release does:
//
//	-ldflags "-X main.version=1.3.0.1.0.0.0-1"
//
// In a platform release it is this repository's full version,
// <semver>.<platform>.<service pack>-<build>; a build any other way says dev.
var version = "dev"

const (
	// The operational KEK wraps the keys the estate uses nightly.
	OperationalKEKEnv = "ARTIO_KEYRING_KEK"

	// The restricted KEK wraps copies retained past an erasure under a
	// retention obligation. Different custodians, different blast radius.
	// Primary only: a read-only vault refuses to start with it set.
	RestrictedKEKEnv = "ARTIO_KEYRING_KEK_RESTRICTED"

	// The prior versions each set can still unwrap with, as version:hex pairs.
	// A rotation needs them: until every row has moved, some are under a key
	// that is no longer current.
	OperationalPriorKEKEnv = "ARTIO_KEYRING_KEK_PRIOR"
	RestrictedPriorKEKEnv  = "ARTIO_KEYRING_KEK_RESTRICTED_PRIOR"

	// The credential for endpoints that expose or alter identity.
	RestrictedCapabilityEnv = "ARTIO_KEYRING_RESTRICTED_CAPABILITY"

	// The credential for reaching the vault at all. Unset refuses every data
	// endpoint, encrypt included; api.Options.APIToken says why writing is not
	// the harmless direction it looks like.
	APITokenEnv = "ARTIO_KEYRING_API_TOKEN" // #nosec G101 -- the name of the environment variable that holds the API token, not the token

	DSNEnv = "ARTIO_KEYRING_DSN"

	// AckEnvName is named here only so the flag's help text can mention it.
	AckEnvName = "ARTIO_KEYRING_ACCEPT_UNREPLICATED_KEYS"

	// ExpectedCallersEnv names how many requests the estate will have in
	// flight at once (sources x per-source keyring concurrency). Set, it
	// replaces PoolFloor in the startup check.
	ExpectedCallersEnv = "ARTIO_KEYRING_EXPECTED_CALLERS"
)

// PoolFloor is the pool_max_conns below which artio-keyringd warns at startup.
//
// The rule is that the pool must exceed the number of concurrent callers: each
// request holds exactly one connection from Begin to Commit, so a pool smaller
// than the callers queues them (slow, not stuck). It used to be 2x, because a
// minting request took a second connection for the replication gate while
// holding the first, and past pool/2 callers that hung the service outright;
// the gate now runs on the request's own transaction. 128 covers the 8-box
// estate (3 sources x 16 x 2) with headroom; the 11-box estate installs 256.
// A warning rather than a refusal: a small pool is a throughput problem now,
// not a correctness one.
const PoolFloor = 128

// checkPoolSize warns when the pool cannot hold one connection per expected
// caller. pgx defaults pool_max_conns to max(4, NumCPU) when the DSN does not
// set it, which is the case that bites.
func checkPoolSize(maxConns int32, expectedCallers string) (string, bool) {
	floor, what := int64(PoolFloor), fmt.Sprintf("the floor of %d", PoolFloor)
	if v := strings.TrimSpace(expectedCallers); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n <= 0 {
			return fmt.Sprintf("%s=%q is not a positive integer; ignoring it", ExpectedCallersEnv, v), true
		}
		floor, what = n+1, fmt.Sprintf("%s=%d", ExpectedCallersEnv, n)
	}
	if int64(maxConns) >= floor {
		return "", false
	}
	return fmt.Sprintf("pool_max_conns is %d, below %s: the pool must exceed the number "+
		"of concurrent callers (each request holds one connection for its whole "+
		"transaction), or requests queue for a connection. Set pool_max_conns in %s",
		maxConns, what, DSNEnv), true
}

// ReservedConns are the pool connections not available to requests: the
// LISTEN connection, held for the life of the process, and one for the
// coverage refresh and the identity re-check.
const ReservedConns = 2

// inFlightLimit resolves -max-inflight. Auto (negative) keeps requests below
// the pool so a request never queues inside pgxpool, where the wait has no
// bound; it is never less than one.
func inFlightLimit(flagValue int, poolMax int32) int {
	if flagValue >= 0 {
		return flagValue
	}
	return max(int(poolMax)-ReservedConns, 1)
}

func deterministicMode(disabled bool, rate float64) string {
	switch {
	case disabled:
		return "disabled"
	case rate > 0:
		return fmt.Sprintf("limited to %g values/s per caller", rate)
	}
	return "unlimited"
}

// exitLacksKEK is how -match-hex-keks ends when every KEK that is here matches its twin, and
// rows need one that is not here, or it could not be read whether they do. Making a key set of
// what there is does no harm then. Destroying the hex files does: a KEK that is found later can
// be added to those, and not to a key set.
const exitLacksKEK = 3

// exitUnchecked is how -check-keks ends when a KEK could not be tried on the rows under it, or
// it could not be found out whether one is missing, however long it waited.
const exitUnchecked = 4

func main() {
	hangup := catchHangup()
	if len(os.Args) > 1 && os.Args[1] == "key-set" {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
		slog.SetDefault(logger)
		strict, err := secretenv.Strict(secretenv.OS, false, false)
		if err != nil {
			fatalf("%v", err)
		}
		requireSecretFiles = strict
		if err := keySetCommand(context.Background(), os.Args[2:]); err != nil {
			fatalf("key-set: %v", err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "clean" {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("service", "keyvault-clean")
		slog.SetDefault(logger)
		err := cleanCommand(os.Args[2:])
		var wait *remains.Pending
		if errors.As(err, &wait) {
			os.Exit(exitPending) // the run's own log has said why
		}
		if err != nil {
			fatalf("clean: %v", err)
		}
		return
	}
	addr := flag.String("addr", ":18090", "listen address")
	indexPath := flag.String("index", "",
		"path to the mapped resolve index; empty keeps every subject in the heap")
	buildIndex := flag.Bool("build-index", false,
		"write the mapped index from the database and exit")
	maxInMemory := flag.Int("max-people-in-memory", 0,
		"how many people who are not in the index file are held in memory at most, at some 320 bytes each; the others are asked of the database. "+
			"0 is as many as fit: up to a quarter of the host's memory, or of the limit on this process, and while a quarter is free")
	whenItPays := flag.Bool("when-it-pays", false,
		"with -build-index: build only when there is no usable file yet or a tenth of the people are not in it, and never while artio-keyringd clean is at work. "+
			"Exits 0 either way, so it can be called each night")
	indexNotes := flag.String("index-notes", string(remains.NotesDir),
		"the place on this host where the daemon notes an index file that the vault does not know of, while it cannot be told. That of artio-keyringd clean has to be the same")
	deleteIndex := flag.Bool("delete-index", false,
		"overwrite and remove the file that -index names, and what is beside it, and exit. No daemon may be serving from it")
	devUnprotected := flag.Bool("dev-allow-unprotected-memory", false,
		"start without the memory protections; for a development machine that "+
			"cannot apply them, never for a deployment holding real keys")
	kekVersion := flag.Int("kek-version", 1,
		"which KEK version the environment holds; recorded on every key wrapped")
	kekSetDir := flag.String("kek-set", "",
		"the directory of the vault's key set in use, instead of KEKs in hex: a KMS opens it at start. See artio-keyringd key-set")
	matchHexFlag := flag.Bool("match-hex-keks", false,
		"with -kek-set, open the set, compare every KEK with the ones configured in hex and check them against rows, and exit: "+
			"0 only if the hex files may be destroyed")
	checkOnly := flag.Bool("check-keks", false,
		"open every KEK this vault is configured with, check them against rows and exit: 0 only if a start now would have its keys, 4 if that could not be found out")
	migrate := flag.Bool("migrate", false, "apply the schema and exit")
	classSpec := flag.String("retention-classes", "aml:2555,audit-7y:2555,kyc:1825",
		"retention classes as name:days, comma separated; the obligations are the "+
			"estate's, and an attestation is only as truthful as the schedule it was given")
	skipRepGate := flag.String("skip-replication-gate", "",
		"reason for minting, and making the other writes that need one, without a synchronous standby; additionally requires "+
			AckEnvName+" and is time-boxed by -skip-replication-gate-for")
	skipFor := flag.Duration("skip-replication-gate-for", time.Hour,
		"how long the skip lasts before those writes pause again (max 12h)")
	certFile := flag.String("tls-cert", "",
		"server certificate. Required unless -dev-allow-plaintext: this service "+
			"answers with wrapped data encryption keys, and a caller that cannot "+
			"tell the vault from anything else on the network is a caller that "+
			"hands its subjects' keys to whatever answers")
	keyFile := flag.String("tls-key", "", "server private key for -tls-cert")
	clientCA := flag.String("client-ca", "",
		"CA that signs client certificates. Set, every caller must present one "+
			"signed by it: the API token says which caller, the certificate says "+
			"it is on the estate at all")
	devAllowPlaintext := flag.Bool("dev-allow-plaintext", false,
		"serve HTTP without TLS. For the single-host test environment, where the "+
			"whole estate is one machine's loopback; never for a deployment")
	adminAddr := flag.String("admin-addr", "",
		"listener for /metrics, /live and /ready; empty disables it (or ADMIN_ADDR)")
	maxInFlight := flag.Int("max-inflight", -1,
		"data requests served at once; the rest queue for -queue-wait and are then "+
			"refused with a retryable 503. -1 sizes it from the pool: pool_max_conns "+
			"less the two connections the listener and the background refresh hold. 0 is unbounded")
	queueWait := flag.Duration("queue-wait", api.DefaultQueueWait,
		"how long a request waits for an in-flight slot before it is refused")
	noDeterministic := flag.Bool("disable-deterministic-encryption", false,
		"refuse determinism \"subject\" on /v1/encrypt, closing the equality oracle "+
			"for a deployment that never joins on ciphertext (docs/THREAT-MODEL.md)")
	detRate := flag.Float64("deterministic-rate", 0,
		"values per second each caller may encrypt deterministically; 0 is unlimited. "+
			"The caller is the client certificate subject under mutual TLS, else the remote address")
	detBurst := flag.Int("deterministic-burst", 0,
		"values one caller may encrypt deterministically at once under -deterministic-rate; "+
			"at least the largest batch a client sends (default one second's worth)")
	revealPolicy := flag.String("reveal-policy", "",
		"reveal policy (trusted workload identity issuers and grants, JSON); routes POST /v1/reveal/decrypt, "+
			"/v1/reveal/check and /v1/reveal/export. "+
			"Empty leaves the route off")
	revealAudience := flag.String("reveal-audience", "artio-keyring",
		"the audience workload identity tokens must name for this vault")
	logLevel := flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
	logFormat := flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
	requireFiles := flag.Bool(secretenv.RequireFilesFlag, false,
		"refuse a secret supplied as a plain environment variable (the default; kept so "+
			"existing units still parse, and it wins over -"+secretenv.AllowEnvFlag+")")
	allowEnv := flag.Bool(secretenv.AllowEnvFlag, false,
		"accept a KEK, credential or the DSN from its plain environment variable NAME, "+
			"warned about once, instead of only from NAME_FILE (or "+secretenv.AllowEnvEnv+"=1)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("artio-keyringd", version)
		return
	}

	rt := obs.NewRuntime(obs.RuntimeConfig{
		Service: "keyvault", LogLevel: *logLevel, LogFormat: *logFormat, AdminAddr: *adminAddr,
	})
	logger = rt.Log
	slog.SetDefault(logger)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(ctx)
	}()

	if *deleteIndex {
		if *indexPath == "" {
			fatalf("-delete-index needs -index to say which")
		}
		name, err := pgstore.DeleteIndex(context.Background(), *indexPath, remains.HostNotes(*indexNotes))
		if err != nil {
			fatalf("the index file is not deleted: %v", err)
		}
		infof("%s is overwritten and removed, with what was beside it. If no daemon here will have one again, say so on the primary's host: "+
			"artio-keyringd clean -forget index:%s -by <who>", *indexPath, name)
		return
	}

	strict, err := secretenv.Strict(secretenv.OS, *requireFiles, *allowEnv)
	if err != nil {
		fatalf("%v", err)
	}
	requireSecretFiles = strict
	if !strict {
		warnf("environment secrets allowed (-%s or %s): a secret in a plain environment "+
			"variable is accepted and warned about", secretenv.AllowEnvFlag, secretenv.AllowEnvEnv)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Settled before anything connects, so a misconfiguration is refused first.
	if *matchHexFlag && *kekSetDir == "" {
		fatalf("-match-hex-keks needs -kek-set")
	}
	if (*matchHexFlag || *checkOnly) && *kekSetDir != "" { // a command, which root can give, and no daemon
		if err := set.LookAsRoot(*kekSetDir); err != nil {
			fatalf("-kek-set: %v", err)
		}
	}
	if *kekSetDir != "" && !*matchHexFlag {
		if err := refuseHexBesideSet(processEnv{}); err != nil {
			fatalf("%v", err)
		}
	}

	dsn, err := secretString(processEnv{}, DSNEnv)
	if err != nil {
		fatalf("%v", err)
	}
	if dsn == "" {
		fatalf("%s (or %s%s) is required", DSNEnv, DSNEnv, secretenv.FileSuffix)
	}

	db, err := openDatabase(ctx, dsn)
	if err != nil {
		fatalf("connecting: %v", err)
	}
	pool := db.pool
	defer pool.Close()
	if msg, warn := checkPoolSize(pool.Config().MaxConns, getenv(ExpectedCallersEnv)); warn {
		warnf("%s", msg)
	}
	inFlight := inFlightLimit(*maxInFlight, pool.Config().MaxConns)

	if *migrate {
		if err := pgstore.Migrate(ctx, pool, func(m string) { infof("%s", m) }); err != nil {
			var not *pgstore.NotOurs
			if errors.As(err, &not) { // for a person, who takes statements from it: as text, and not in one line of the log
				fmt.Fprintf(os.Stderr, "\nartio-keyringd -migrate stops: %v\n\n", not)
				fatalf("%v: %d of them are named above", pgstore.ErrNotOurs, not.Things())
			}
			fatalf("%v", err)
		}
		infof("schema applied")
		return
	}

	// Before either KEK is read, and before any request can put a plaintext
	// value in this process's memory. Artio Custody applies the same three
	// protections in every service that holds key material; this vault now
	// holds more than that — under the data-in endpoints it holds the values
	// themselves for the length of a request — so it applies them too.
	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		fatalf("memory hygiene: %v", err)
	}
	infof("memory hygiene: %s", report)
	// A locked heap can only grow, so it is capped and paced here — see hygiene.HeapPolicy.
	infof("%s", hygiene.ApplyHeapPolicy(report.Locked()))

	// What this vault is allowed to do, asked of the database rather than
	// configured. Encryption mints and needs the primary; decryption only
	// resolves, which is what a standby is for. Asked before a KEK is read, because
	// the answer decides whether the restricted one is read at all.
	role, err := pgstore.ProbeRole(ctx, pool)
	if err != nil {
		fatalf("could not determine whether this vault serves a primary or a standby, "+
			"which decides whether it may hold the restricted KEK: %v", err)
	}
	var op, res *subjectkey.Set
	if *kekSetDir != "" {
		// Every wrapped KEK is bound to this, and it comes from the database rather
		// than from the set it is compared with.
		vaultID, err := pgstore.VaultID(ctx, pool)
		if err != nil {
			fatalf("%v", err)
		}
		// One bound for every KEK, its retries included.
		kmsCtx, done := context.WithTimeout(ctx, wrapped.StartTimeout)
		op, res, err = setKEKs(kmsCtx, *kekSetDir, vaultID, role)
		done()
		if err != nil {
			fatalf("%v", err)
		}
	} else {
		if op, err = kekSetFrom(processEnv{}, OperationalKEKEnv, OperationalPriorKEKEnv, *kekVersion, operational); err != nil {
			fatalf("%v", err)
		}
		if res, err = restrictedKEKFor(processEnv{}, role, *kekVersion); err != nil {
			fatalf("%v", err)
		}
	}

	classes, err := pgstore.ParseClasses(*classSpec)
	if err != nil {
		fatalf("-retention-classes: %v", err)
	}

	store, err := pgstore.New(pgstore.Options{
		Pool: pool, Operational: op, Restricted: res, Classes: classes,
		ReadOnly: role == pgstore.RoleReadOnly, Metrics: rt.Metrics,
	})
	if err != nil {
		fatalf("%v", err)
	}

	// Under every custody: a wrong hex file is as wrong as a wrong wrapped one.
	checkKEKs := store.CheckKEKs
	if *matchHexFlag {
		checkKEKs = func(ctx context.Context) ([]pgstore.KEKCheck, error) {
			return store.CheckKEKsWithin(ctx, askedTimeout)
		}
	}
	if *checkOnly {
		checkKEKs = func(ctx context.Context) ([]pgstore.KEKCheck, error) {
			return store.CheckKEKsWithin(ctx, vouchTimeout)
		}
	}
	var lacks error
	var unknown []string
	checks, err := checkKEKs(ctx)
	reportKEKChecks(checks)
	// Not a reason to end a start: whatever is lost is lost already, and the rest is served.
	// Where somebody asks whether the KEKs are all here, it is the answer.
	if err == nil {
		var missing []pgstore.MissingKEK
		if missing, unknown, err = store.MissingKEKs(ctx, missingKEKTimeout(*checkOnly, *matchHexFlag)); err == nil {
			lacks = reportMissingKEKs(missing, unknown, *kekSetDir != "")
			if *checkOnly && len(missing) > 0 {
				err = lacks
			}
		}
	}
	if whole, ierr := store.HasRotationIndex(ctx); ierr == nil && !whole {
		warnf("subject_rotation_idx is missing, or was left half built: until it is there a rotation and the KEK coverage read the whole table. artio-keyringd -migrate builds it, beside the vault's work")
	}
	if *checkOnly && err == nil {
		if open := unprovedKEKs(checks, unknown); open != nil {
			logger.Error("kek check: " + open.Error())
			os.Exit(exitUnchecked)
		}
		fmt.Printf("opened: the operational KEK versions %v", op.Versions())
		if res != nil {
			fmt.Printf(", the restricted %v", res.Versions())
		}
		fmt.Println()
		return
	}
	if *matchHexFlag {
		if err == nil {
			kmsCtx, done := context.WithTimeout(ctx, wrapped.StartTimeout)
			err = matchHexKEKs(kmsCtx, processEnv{}, *kekSetDir, role, *kekVersion, checks, os.Stdout)
			done()
		}
	}
	if err != nil {
		fatalf("%v", err)
	}
	if *matchHexFlag {
		if lacks != nil {
			fmt.Fprintf(os.Stderr, "the KEKs that are here match. %v\n", lacks)
			os.Exit(exitLacksKEK)
		}
		return
	}

	// Whether the gate may be skipped is the database's decision, not the
	// command line's: it depends on whether this vault has ever minted with a
	// standby in sync, which no flag can un-say.
	if *skipRepGate != "" {
		if err := store.AuthoriseSkip(ctx, *skipRepGate,
			getenv(pgstore.AckEnv), *skipFor); err != nil {
			fatalf("%v", err)
		}
	}

	// Report replication at startup rather than only at the first mint, so an
	// operator learns about a missing standby when they deploy and not at 2am
	// when the nightly load stops.
	if status, err := store.ReplicationStatus(ctx); err != nil {
		warnf("could not read replication status: %v", err)
	} else if status.Enforcing() {
		infof("replication: %s", status.Explain())
	} else if *skipRepGate != "" {
		until := time.Now().Add(*skipFor)
		warnf("minting without a synchronous standby until %s, because: %s",
			until.Format(time.RFC3339), *skipRepGate)
		warnf("keys minted in this window are recorded as unreplicated " +
			"and may not survive a failover; an erasure in it says so in its attestation")
		infof("replication: %s", status.Explain())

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
						warnf("still minting unreplicated; %s left of the window",
							remaining.Round(time.Minute))
					} else {
						infof("the unreplicated window has closed; minting, erasure, purges, rotation, links, retention holds and investigations are paused " +
							"until a standby returns")
						return
					}
				}
			}
		}()
	} else {
		infof("minting, erasure, purges, rotation, links, retention holds and investigations are PAUSED until a standby returns: %s", status.Explain())
	}

	if gs, err := store.GateState(ctx); err == nil && gs.HasEverEnforced {
		infof("this vault has minted under synchronous replication since %s; "+
			"the gate can no longer be skipped here", gs.FirstEnforcedAt.Format(time.RFC3339))
	}

	if role == pgstore.RoleReadOnly {
		infof("role: READ-ONLY — serving a standby. Keys already issued can be " +
			"resolved; minting, erasure, linking, purging, retention holds and " +
			"investigations must go to the primary. The restricted KEK is not loaded")
	}

	// Rebuild the resolve index before serving. A full scan, which is what
	// makes it complete enough to be trusted to say a subject is absent.
	start := time.Now()
	if *buildIndex {
		if *indexPath == "" {
			fatalf("-build-index needs -index to say where to write it")
		}
		store.UseIndexNotes(remains.HostNotes(*indexNotes))
		started := time.Now()
		var n int
		var why string
		if *whenItPays {
			var paid bool
			if n, paid, why, err = store.BuildIndexWhenItPays(ctx, *indexPath); err == nil && !paid {
				infof("no index is built: %s", why)
				return
			}
		} else {
			n, err = store.BuildIndex(ctx, *indexPath)
		}
		if err != nil {
			fatalf("building index: %v", err)
		}
		fi, _ := os.Stat(*indexPath)
		var size int64
		if fi != nil {
			size = fi.Size()
		}
		if why != "" {
			infof("an index was built: %s", why)
		}
		infof("index built: %d subjects, %.1f MB, in %s",
			n, float64(size)/(1<<20), time.Since(started).Round(time.Millisecond))
		if pgstore.OldIndexFiles(*indexPath) > 0 {
			infof("a daemon still serves from the file before it, which has everybody's wrapped key: it is overwritten when that daemon starts again")
		}
		return
	}

	if err := store.KnowIndex(ctx, *indexPath, remains.HostNotes(*indexNotes), logger); err != nil {
		fatalf("%v", err)
	}
	store.UseMappedIndex(*indexPath)
	store.LimitIndexMemory(*maxInMemory)
	if err := store.LoadIndex(ctx); err != nil {
		fatalf("loading the resolve index: %v", err)
	}
	live, erased, _, _ := store.IndexStats()
	keysHeld, sightingsHeld := store.IndexHeld()
	infof("resolve index: %d live, %d erased, %d wrapped keys in the mapped file, "+
		"%d in the delta, %d sightings in the delta, loaded in %s",
		live, erased, store.IndexMappedKeys(), keysHeld, sightingsHeld,
		time.Since(start).Round(time.Millisecond))
	people := store.IndexPeople()
	if w := people.Warning(); w != "" {
		warnf("%s. %d people are in the file, %d in memory beside it, and %d only in the database", w, people.File, people.Memory, people.Database)
	}

	go store.KeepIndexClean(ctx, logger)

	if err := followOnHangup(ctx, hangup, db, store); err != nil {
		fatalf("%v", err)
	}

	// Keep this process's index in step with erasures made by other vault
	// processes. Without it a second process would go on serving keys for
	// people this one has erased — and attested to erasing.
	go func() {
		keepListening(ctx, func() error { return store.Listen(ctx, slog.NewLogLogger(logger.Handler(), slog.LevelInfo)) }, time.Second)
	}()

	cap, err := secretString(processEnv{}, RestrictedCapabilityEnv)
	if err != nil {
		fatalf("%v", err)
	}
	token, err := secretString(processEnv{}, APITokenEnv)
	if err != nil {
		fatalf("%v", err)
	}
	if token == "" {
		// Said once, loudly, at startup rather than only per refused request:
		// a vault that answers nothing is a confusing thing to debug from the
		// caller's side, and the cause is one environment variable.
		logger.Warn("no vault token is set; every data endpoint will refuse",
			"env", APITokenEnv)
	}
	if cap == "" {
		infof("restricted access is disabled: /v1/link is closed on this deployment")
	}

	// The KEK-coverage readiness check reads this snapshot rather than scanning
	// the subject table on every probe.
	go finishKEKChecks(ctx, store, checks, unknown, *kekSetDir != "")
	store.StartCoverageRefresh(ctx, 60*time.Second, 10*time.Minute)
	api.WatchKEKs(ctx, store, rt.Metrics)
	rt.Ready = api.Readiness(store)
	if err := rt.ServeAdmin(); err != nil {
		fatalf("admin listener: %v", err)
	}

	serveTLS := *certFile != "" || *keyFile != ""
	if serveTLS && (*certFile == "" || *keyFile == "") {
		fatalf("-tls-cert and -tls-key go together")
	}
	if !serveTLS && !*devAllowPlaintext {
		fatalf("refusing to serve keys over plaintext: pass -tls-cert and -tls-key, " +
			"or -dev-allow-plaintext on a single-host test environment")
	}
	tlsCfg, err := serverTLS(*clientCA)
	if err != nil {
		fatalf("%v", err)
	}

	var policy *reveal.Policy
	if *revealPolicy != "" {
		// The grant counters (ceilings, rate, bulk_above) live in this
		// vault's database, so replicas share them and a restart keeps them.
		// A schema without their tables is refused here, not at the first
		// reveal.
		st, err := revealstate.New(pool)
		if err != nil {
			fatalf("%v", err)
		}
		if err := st.Ping(ctx); err != nil {
			fatalf("%v (run artio-keyringd -migrate)", err)
		}
		policy, err = reveal.Load(*revealPolicy, reveal.Options{Audience: *revealAudience, State: dbRevealState{st}})
		if err != nil {
			fatalf("%v", err)
		}
		infof("reveal policy loaded: %d grants, audience %s", policy.Grants(), *revealAudience)
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: api.Routes(api.Options{
			Store: store, RestrictedCapability: cap, APIToken: token,
			MaxInFlight: inFlight, QueueWait: *queueWait,
			DisableDeterministic: *noDeterministic,
			DeterministicRate:    *detRate, DeterministicBurst: *detBurst,
			Logger: logger, Metrics: rt.Metrics, Tracer: rt.Tracer,
			Reveal: policy,
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		TLSConfig:         tlsCfg,
	}

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	how := "plaintext"
	if serveTLS {
		how = "TLS"
		if *clientCA != "" {
			how = "mutual TLS"
		}
	}
	infof("artio-keyringd on %s over %s (KEK version %d, retention classes %s, "+
		"in-flight limit %d, deterministic encryption %s)",
		*addr, how, op.Version(), *classSpec, inFlight, deterministicMode(*noDeterministic, *detRate))
	if serveTLS {
		err = srv.ListenAndServeTLS(*certFile, *keyFile)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatalf("%v", err)
	}
	infof("stopped")
}

// serverTLS is the listener's configuration: TLS 1.3 as a floor, and client
// certificates when a CA is named. TLS 1.3 is where Go negotiates the hybrid
// post-quantum key exchange (X25519MLKEM768); 1.2 has none, and a wrapped key
// sent over it could be recorded now and decrypted later.
//
// The API token authenticates the caller. The certificate is a second, earlier
// question — whether the thing connecting belongs on this estate — and it is
// asked before any request body is read, which is where a token check happens.
func serverTLS(clientCA string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if clientCA == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(clientCA) // #nosec G304 -- the path is artio-keyringd's -client-ca flag
	if err != nil {
		return nil, fmt.Errorf("reading client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("client CA %s contains no usable certificates", clientCA)
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

// logger is the process logger; the request path logs through api.Options.
var logger = slog.Default()

func infof(format string, a ...any) { logger.Info(fmt.Sprintf(format, a...)) }
func warnf(format string, a ...any) { logger.Warn(fmt.Sprintf(format, a...)) }
func fatalf(format string, a ...any) {
	logger.Error(fmt.Sprintf(format, a...))
	os.Exit(1)
}

// requireSecretFiles is strict mode, resolved once in main before any secret
// is read. On unless the operator opted in to environment secrets.
var requireSecretFiles = true

// envWarnings keeps the environment-form warning to one per variable.
var envWarnings = &secretenv.Warnings{}

// loadSecret reads name through secretenv. In strict mode, the default, the
// environment form is refused; under the opt-in it is accepted and warned
// about, once per variable.
func loadSecret(env secretenv.Env, name string) ([]byte, error) {
	b, src, err := secretenv.LoadStrict(env, name, requireSecretFiles)
	if err != nil {
		return nil, err
	}
	if src == secretenv.Var && envWarnings.First(name) {
		logger.Warn(secretenv.EnvWarning(name), "env", name)
	}
	return b, nil
}

// secretString is loadSecret for the credentials the service keeps for its
// whole life as strings. The bytes it read are cleared; the string is not,
// and cannot be.
func secretString(env secretenv.Env, name string) (string, error) {
	b, err := loadSecret(env, name)
	if err != nil {
		return "", err
	}
	defer secretenv.Clear(b)
	return string(b), nil
}

// restrictedKEKFor loads the restricted KEK set for a vault in role, or
// refuses.
//
// A primary needs it: retention holds wrap under it and investigations unwrap
// with it. A read-only vault does neither — both are made at the primary — so
// it must not hold the key, and a restricted KEK supplied to one, in either
// the variable or the _FILE form, current or prior, is refused rather than
// ignored: a configuration that hands the key to the decrypting region is
// a mistake to fix, not a default to work around. Nothing is read when it
// refuses, so a supplied file is never opened.
func restrictedKEKFor(env secretenv.Env, role pgstore.Role, version int) (*subjectkey.Set, error) {
	if role != pgstore.RoleReadOnly {
		return kekSetFrom(env, RestrictedKEKEnv, RestrictedPriorKEKEnv, version, restricted)
	}
	var supplied []string
	for _, name := range []string{
		RestrictedKEKEnv, RestrictedKEKEnv + secretenv.FileSuffix,
		RestrictedPriorKEKEnv, RestrictedPriorKEKEnv + secretenv.FileSuffix,
	} {
		if v, ok := env.Lookup(name); ok && strings.TrimSpace(v) != "" {
			supplied = append(supplied, name)
		}
	}
	if len(supplied) > 0 {
		return nil, fmt.Errorf("refusing to start: this vault serves a standby (read-only), "+
			"which never uses the restricted KEK, but %s is set. Remove it from this "+
			"vault's configuration; the restricted KEK belongs only at the primary",
			strings.Join(supplied, ", "))
	}
	return nil, nil
}

// kekSetFrom builds the set of keys this vault can unwrap with.
//
// The current key is name (or name_FILE) at the declared version. Older
// versions are priorName as a list of version:hex separated by commas or
// newlines, and exist so a rotation can run while the vault serves: rows not
// yet re-wrapped are still under a previous key, and a vault started without
// it would report them unreadable rather than merely unopened.
//
//	ARTIO_KEYRING_KEK_PRIOR="1:9f3a...,2:c40b..."
//
// Retiring a key means removing it from that list, and it is the last step of a
// rotation rather than the first: while any row still records a version, the
// key for it has to be here.
func kekSetFrom(env secretenv.Env, name, priorName string, version int, label string) (*subjectkey.Set, error) {
	var keks []*subjectkey.KEK
	if err := eachKEK(env, name, priorName, version, func(name string, raw []byte, version int) error {
		key, err := decodeKEK(name, raw)
		if err != nil {
			return err
		}
		defer secretenv.Clear(key)
		k, err := subjectkey.NewKEK(key, version, label)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		keks = append(keks, k)
		return nil
	}); err != nil {
		return nil, err
	}
	return subjectkey.NewSet(keks...)
}

// eachKEK calls use with each KEK that name and priorName hold, still in hex.
func eachKEK(env secretenv.Env, name, priorName string, version int, use func(name string, raw []byte, version int) error) error {
	raw, err := loadSecret(env, name)
	if err != nil {
		return err
	}
	defer secretenv.Clear(raw)
	if len(raw) == 0 {
		return fmt.Errorf("%s (or %s%s) is required: a KEK generated at boot would "+
			"make every key written by the previous process unreadable",
			name, name, secretenv.FileSuffix)
	}
	if err := use(name, raw, version); err != nil {
		return err
	}

	prior, err := loadSecret(env, priorName)
	if err != nil {
		return err
	}
	defer secretenv.Clear(prior)
	entries := bytes.FieldsFunc(prior, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	for _, entry := range entries {
		entry = bytes.TrimSpace(entry)
		if len(entry) == 0 {
			continue
		}
		number, hexKey, found := bytes.Cut(entry, []byte(":"))
		if !found {
			// The entry itself is key material, so it is not echoed.
			return fmt.Errorf("%s: each entry is version:KEK", priorName)
		}
		priorVersion, err := strconv.Atoi(string(bytes.TrimSpace(number)))
		if err != nil {
			return fmt.Errorf("%s: %q is not a version number", priorName, number)
		}
		if err := use(priorName, bytes.TrimSpace(hexKey), priorVersion); err != nil {
			return err
		}
	}
	return nil
}

// dbRevealState is the reveal policy's State over this vault's database: the
// two packages' Charge, Outcome and Refund have the same fields, so each
// converts.
type dbRevealState struct{ s *revealstate.Store }

func (d dbRevealState) Charge(ctx context.Context, c reveal.Charge) (reveal.Outcome, error) {
	o, err := d.s.Charge(ctx, revealstate.Charge(c))
	return reveal.Outcome(o), err
}

func (d dbRevealState) Refund(ctx context.Context, r reveal.Refund) error {
	return d.s.Refund(ctx, revealstate.Refund(r))
}

func (d dbRevealState) Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error) {
	return d.s.Used(ctx, grant, window, now)
}
