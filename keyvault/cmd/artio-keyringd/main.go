// artio-keyringd serves per-subject data encryption keys and destroys them on
// request.
//
// The two KEKs come from the environment and never from a flag: a flag is in
// the process list and in the shell history of whoever started it. In a real
// deployment they come from an HSM partition or a secrets manager, and the two
// have different custodians — that separation is the point of there being two.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-keyring/core/hygiene"
	"github.com/xogtatech/artio-keyring/core/obs"
	"github.com/xogtatech/artio-keyring/core/pgschema"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/api"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

const (
	// The operational KEK wraps the keys the estate uses nightly.
	OperationalKEKEnv = "ARTIO_KEYRING_KEK"

	// The restricted KEK wraps copies retained past an erasure under a
	// retention obligation. Different custodians, different blast radius.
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
	APITokenEnv = "ARTIO_KEYRING_API_TOKEN"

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
	logLevel := flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
	logFormat := flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
	flag.Parse()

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

	dsn := strings.TrimSpace(getenv(DSNEnv))
	if dsn == "" {
		fatalf("%s is required", DSNEnv)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		fatalf("connecting: %v", err)
	}
	defer pool.Close()
	if msg, warn := checkPoolSize(pool.Config().MaxConns, getenv(ExpectedCallersEnv)); warn {
		warnf("%s", msg)
	}

	if *migrate {
		if _, err := pool.Exec(ctx, pgschema.SQL); err != nil {
			fatalf("applying schema: %v", err)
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

	op, err := kekSetFrom(OperationalKEKEnv, OperationalPriorKEKEnv, *kekVersion, "operational")
	if err != nil {
		fatalf("%v", err)
	}
	restricted, err := kekSetFrom(RestrictedKEKEnv, RestrictedPriorKEKEnv, *kekVersion, "restricted")
	if err != nil {
		fatalf("%v", err)
	}

	classes, err := pgstore.ParseClasses(*classSpec)
	if err != nil {
		fatalf("-retention-classes: %v", err)
	}

	store, err := pgstore.New(pgstore.Options{
		Pool: pool, Operational: op, Restricted: restricted, Classes: classes,
		Metrics: rt.Metrics,
	})
	if err != nil {
		fatalf("%v", err)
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
			"and may not survive a failover")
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
						infof("the unreplicated window has closed; minting is paused " +
							"until a standby returns")
						return
					}
				}
			}
		}()
	} else {
		infof("minting is PAUSED until a standby returns: %s", status.Explain())
	}

	if gs, err := store.GateState(ctx); err == nil && gs.HasEverEnforced {
		infof("this vault has minted under synchronous replication since %s; "+
			"the gate can no longer be skipped here", gs.FirstEnforcedAt.Format(time.RFC3339))
	}

	// What this vault is allowed to do, asked of the database rather than
	// configured. Encryption mints and needs the primary; decryption only
	// resolves, which is what a standby is for.
	role, err := store.DetectRole(ctx)
	if err != nil {
		warnf("could not determine this vault's role: %v", err)
	}
	if role == pgstore.RoleReadOnly {
		infof("role: READ-ONLY — serving a standby. Keys already issued can be " +
			"resolved; minting, erasure, linking and purging must go to the primary")
	}

	// Rebuild the resolve index before serving. A full scan, which is what
	// makes it complete enough to be trusted to say a subject is absent.
	start := time.Now()
	if *buildIndex {
		if *indexPath == "" {
			fatalf("-build-index needs -index to say where to write it")
		}
		started := time.Now()
		n, err := store.BuildIndex(ctx, *indexPath)
		if err != nil {
			fatalf("building index: %v", err)
		}
		fi, _ := os.Stat(*indexPath)
		var size int64
		if fi != nil {
			size = fi.Size()
		}
		infof("index built: %d subjects, %.1f MB, in %s",
			n, float64(size)/(1<<20), time.Since(started).Round(time.Millisecond))
		return
	}

	store.UseMappedIndex(*indexPath)
	if err := store.LoadIndex(ctx); err != nil {
		fatalf("loading the resolve index: %v", err)
	}
	live, erased, _, _ := store.IndexStats()
	keysHeld, sightingsHeld := store.IndexHeld()
	infof("resolve index: %d live, %d erased, %d wrapped keys in the mapped file, "+
		"%d in the delta, %d sightings in the delta, loaded in %s",
		live, erased, store.IndexMappedKeys(), keysHeld, sightingsHeld,
		time.Since(start).Round(time.Millisecond))

	// Keep this process's index in step with erasures made by other vault
	// processes. Without it a second process would go on serving keys for
	// people this one has erased — and attested to erasing.
	go func() {
		if err := store.Listen(ctx, slog.NewLogLogger(logger.Handler(), slog.LevelInfo)); err != nil {
			infof("listener stopped: %v", err)
		}
	}()

	cap := getenv(RestrictedCapabilityEnv)
	token := getenv(APITokenEnv)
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
	store.StartCoverageRefresh(ctx, 60*time.Second, 10*time.Minute)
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

	srv := &http.Server{
		Addr: *addr,
		Handler: api.Routes(api.Options{
			Store: store, RestrictedCapability: cap, APIToken: token,
			Logger: logger, Metrics: rt.Metrics, Tracer: rt.Tracer,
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
	infof("artio-keyringd on %s over %s (KEK version %d, retention classes %s)",
		*addr, how, *kekVersion, *classSpec)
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
	pem, err := os.ReadFile(clientCA)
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

func kekFrom(env string, version int, label string) (*subjectkey.KEK, error) {
	raw := strings.TrimSpace(getenv(env))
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
//	ARTIO_KEYRING_KEK_PRIOR="1:9f3a...,2:c40b..."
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

	for _, entry := range strings.Split(getenv(priorEnv), ",") {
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
