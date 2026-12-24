// artio-keyring is the operator's side of an erasure.
//
// It is a separate binary from the vault because the people who run it are not
// the people who run that: a custodian acts on a legal instruction — a deletion
// request, a retention schedule, an investigation authority — and the record of
// what they did has to be independent of the service that did it.
//
// Every command that changes something writes evidence to a file before it
// reports success, and refuses to overwrite one that exists.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/core/link"
	"github.com/xogtatech/artio-keyring/core/secretenv"
	"github.com/xogtatech/artio-keyring/custodian/internal/netproxy"
)

// version is set at link time, as the estate release does:
//
//	-ldflags "-X main.version=1.3.0.1.0.0.0-1"
//
// In a platform release it is this repository's full version,
// <semver>.<platform>.<service pack>-<build>; a build any other way says dev.
var version = "dev"

const (
	EndpointEnv   = "ARTIO_KEYRING_URI"
	CapabilityEnv = "ARTIO_KEYRING_RESTRICTED_CAPABILITY"
	// The bearer every data endpoint requires, the same value artio-keyringd
	// reads. Identity operations need it as well as the capability.
	APITokenEnv = "ARTIO_KEYRING_API_TOKEN" // #nosec G101 -- the name of the environment variable that holds the API token, not the token
)

func main() {
	// One global flag, before the command: flag stops at the first non-flag
	// argument, so the command and its own flags are left in flag.Args().
	requireFiles := flag.Bool(secretenv.RequireFilesFlag, false,
		"refuse a credential supplied as a plain environment variable (the default; kept "+
			"for existing scripts, and it wins over -"+secretenv.AllowEnvFlag+")")
	allowEnv := flag.Bool(secretenv.AllowEnvFlag, false,
		"accept a credential from its plain environment variable NAME, warned about, "+
			"instead of only from NAME_FILE (or "+secretenv.AllowEnvEnv+"=1)")
	allowLoopback := flag.Bool(link.AllowLoopbackHTTPFlag, false,
		"development only: accept "+EndpointEnv+" as plain http to a loopback address, warned about "+
			"(or "+link.AllowLoopbackHTTPEnv+"=1); http to any other host is refused")
	flag.Usage = usage
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("artio-keyring", version)
		return
	}
	args := flag.Args()
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	// The recipient's side of a sealed export touches no vault.
	switch args[0] {
	case "export-keygen":
		os.Exit(cmdExportKeygen(args[1:]))
	case "export-open":
		os.Exit(cmdExportOpen(args[1:]))
	}
	strict, err := secretenv.Strict(secretenv.OS, *requireFiles, *allowEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	endpoint := strings.TrimRight(strings.TrimSpace(getenv(EndpointEnv)), "/")
	if endpoint == "" {
		fmt.Fprintf(os.Stderr, "%s is required\n", EndpointEnv)
		os.Exit(2)
	}
	if err := checkEndpoint(endpoint, *allowLoopback); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	// Both credentials from NAME_FILE (owner-only) or, only under the opt-in,
	// NAME.
	capability, err := credential(processEnv{}, CapabilityEnv, strict)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	token, err := credential(processEnv{}, APITokenEnv, strict)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	// Proxies by the estate's rule (internal/netproxy): HTTPS_PROXY and
	// NO_PROXY honoured, the host-local destinations always direct, a
	// malformed variable refused here, a proxy in use warned once with its
	// credentials redacted and recorded in every evidence file.
	proxy, err := netproxy.Startup(slog.New(slog.NewTextHandler(os.Stderr,
		&slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if proxy != "" {
		evidenceProxy = proxy
	}
	tr, err := netproxy.Transport()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	tlsConf, err := vaultTLS(endpoint, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if tlsConf != nil {
		tr.TLSClientConfig = tlsConf
	}
	c := &client{
		endpoint: endpoint,
		cap:      capability,
		token:    token,
		http: &http.Client{Timeout: 30 * time.Second, Transport: tr,
			// An endpoint changes by configuration, never by a Location
			// header: a redirect could replay the credentials elsewhere or
			// over plain http.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("artio-keyring: vault redirects are not permitted")
			}},
	}

	var code int
	switch args[0] {
	case "status":
		code = cmdStatus(c, args[1:])
	case "erase":
		code = cmdErase(c, args[1:])
	case "link":
		code = cmdLink(c, args[1:])
	case "due":
		code = cmdDue(c, args[1:])
	case "investigate":
		code = cmdInvestigate(c, args[1:])
	case "sweep":
		code = cmdSweep(c, args[1:])
	case "rotation":
		code = cmdRotation(c, args[1:])
	case "rotate":
		code = cmdRotate(c, args[1:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprint(os.Stderr, `artio-keyring — the operator's side of an erasure

  status       what is known about a person, changing nothing
  erase        destroy operational access to a person's data
  link         record that MDM resolved a subject to a master identity
  due          retained copies whose obligation is expiring
  investigate  read a retained copy under a named authority
  sweep        purge retained copies whose obligation has expired
  rotation     which KEK version the estate's keys sit under
  rotate       move keys onto the current KEK, given an approved authorization
  export-keygen  make a recipient key pair for a sealed export (no vault)
  export-open    open a sealed export with the recipient's private key (no vault)

Environment:
  ARTIO_KEYRING_URI                      vault endpoint (required), https
  ARTIO_ALLOW_LOOPBACK_HTTP=1            same as -allow-loopback-http: accept
                                         http to a loopback address, for
                                         development only
  ARTIO_KEYRING_RESTRICTED_CAPABILITY    credential for identity operations
  ARTIO_KEYRING_API_TOKEN                the vault's bearer token (required)
  ARTIO_ALLOW_ENV_SECRETS=1              same as -allow-env-secrets
  ARTIO_KEYRING_CA                       CA file to verify the vault with
                                         (default: the system's)
  ARTIO_KEYRING_CLIENT_CERT, _KEY        certificate and key files to present;
                                         a vault run with -client-ca, as the
                                         estate installs it, requires them

Each credential is read from NAME_FILE, an owner-only file, and the plain
variable NAME is refused. Where a file is not possible, -allow-env-secrets
before the command accepts NAME and warns about it:

  ARTIO_KEYRING_API_TOKEN_FILE=/run/keyring/api-token \
    artio-keyring status -subject mainframe:400
  artio-keyring -allow-env-secrets status -subject mainframe:400

-require-secret-files (ARTIO_REQUIRE_SECRET_FILES=1) restates the default and
wins over the opt-in.

A rotation is approved before it runs. Propose it as a pull request, and once
that has merged with the reviews your branch protection requires, hand the
record of it to the vault:

  artio-keyring rotate -from 1 -authorization approved.json
`)
}

func cmdStatus(c *client, args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	subject := fs.String("subject", "", "namespaced subject, e.g. mainframe:400")
	_ = fs.Parse(args)
	if *subject == "" {
		fmt.Fprintln(os.Stderr, "-subject is required")
		return 2
	}

	// A read, and only a read. This is a GET against an endpoint that exists
	// precisely so that asking the question cannot answer it: the first
	// implementation probed by requesting a key, which minted on a miss, so
	// asking about someone who had never appeared in a load created them and
	// then reported them live.
	body, code, err := c.do(http.MethodGet,
		"/v1/subject?subject="+url.QueryEscape(*subject), nil, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "vault returned %d\n", code)
		return 1
	}

	switch body["state"] {
	case "live":
		fmt.Printf("%s: live — operational key available\n", *subject)
	case "erased":
		fmt.Printf("%s: erased — operational key destroyed", *subject)
		if at, ok := body["erased_at"].(string); ok {
			fmt.Printf(" at %s", at)
		}
		fmt.Println()
	default:
		// Distinct from live, and the distinction is the point: this person
		// holds no key here, and asking did not give them one.
		fmt.Printf("%s: unknown — no key has ever been issued\n", *subject)
	}
	if canon, ok := body["canonical"].(string); ok && canon != *subject {
		fmt.Printf("  resolves to %s\n", canon)
	}
	if g := strs(body["group"]); len(g) > 1 {
		fmt.Printf("  one identity with %s\n", strings.Join(without(g, *subject), ", "))
	}
	if ds := strs(body["datasets"]); len(ds) > 0 {
		fmt.Printf("  seen in %s\n", strings.Join(ds, ", "))
	}
	return 0
}

func cmdErase(c *client, args []string) int {
	fs := flag.NewFlagSet("erase", flag.ExitOnError)
	subject := fs.String("subject", "", "namespaced subject")
	reason := fs.String("reason", "", "why, e.g. a deletion request reference")
	requested := fs.String("requested", "",
		"the date the request was received (YYYY-MM-DD or RFC3339). The statutory\n"+
			"window runs from here, not from today: a controller cannot act on receipt,\n"+
			"it has to verify the requester and check for holds first")
	dir := fs.String("evidence-dir", "erasure-evidence", "where attestations are written")
	_ = fs.Parse(args)
	if *subject == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "-subject and -reason are required")
		return 2
	}

	payload := map[string]any{"subject": *subject, "reason": *reason}
	if *requested != "" {
		at, err := parseWhen(*requested)
		if err != nil {
			fmt.Fprintf(os.Stderr, "-requested: %v\n", err)
			return 2
		}
		payload["requested_at"] = at.Format(time.RFC3339)
	}
	body, code, err := c.do(http.MethodPost, "/v1/erase", payload, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "erase refused (%d): %v\n", code, body["error"])
		explainPaused(code, body)
		return 1
	}

	path, err := writeEvidence(*dir, "erase", *subject, body)
	if err != nil {
		// The keys are already destroyed, and this is not recoverable by
		// retrying — so say what happened rather than reporting a clean
		// failure that implies nothing was done.
		fmt.Fprintf(os.Stderr,
			"THE ERASURE COMMITTED BUT THE EVIDENCE DID NOT: %v\nattestation follows:\n", err)
		enc := json.NewEncoder(os.Stderr)
		enc.SetIndent("", "  ")
		_ = enc.Encode(body)
		return 1
	}

	fmt.Printf("%s: erased\n", *subject)
	if ids := strs(body["identities_covered"]); len(ids) > 1 {
		fmt.Printf("  covering %s\n", strings.Join(ids, ", "))
	}
	if ds := strs(body["datasets_affected"]); len(ds) > 0 {
		fmt.Printf("  across %s\n", strings.Join(ds, ", "))
	}
	if ks := strs(body["keys_destroyed"]); len(ks) > 0 {
		fmt.Printf("  %d key(s) destroyed: %s\n", len(ks), strings.Join(ks, ", "))
	}
	if comp, ok := body["compliance"].(map[string]any); ok {
		if measured, _ := comp["measured"].(bool); measured {
			within, _ := comp["within_window"].(bool)
			verdict := "within"
			if !within {
				verdict = "OUTSIDE"
			}
			fmt.Printf("  actioned in %v of %v days — %s the statutory window\n",
				comp["elapsed_days"], comp["window_days"], verdict)
		} else {
			fmt.Println("  no request date given, so this cannot be placed against the window")
		}
	}
	fmt.Printf("  evidence: %s\n", path)
	return 0
}

// parseWhen accepts a plain date as well as a timestamp. A deletion request
// arrives on a day, not at an instant, and asking an operator to render one as
// RFC3339 invites them to guess a time.
func parseWhen(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not YYYY-MM-DD or RFC3339", s)
}

func cmdLink(c *client, args []string) int {
	fs := flag.NewFlagSet("link", flag.ExitOnError)
	subject := fs.String("subject", "", "the source-local subject")
	master := fs.String("master", "", "the enterprise identity it resolves to")
	authority := fs.String("authority", "", "who asserted this, e.g. MDM")
	reference := fs.String("reference", "", "the record of that assertion")
	dir := fs.String("evidence-dir", "erasure-evidence", "where records are written")
	_ = fs.Parse(args)
	if *subject == "" || *master == "" || *authority == "" || *reference == "" {
		fmt.Fprintln(os.Stderr,
			"-subject, -master, -authority and -reference are all required: a link is permanent")
		return 2
	}
	if c.cap == "" {
		fmt.Fprintf(os.Stderr, "%s is required to link identities\n", CapabilityEnv)
		return 2
	}

	body, code, err := c.do(http.MethodPost, "/v1/link", map[string]any{
		"subject": *subject, "master": *master,
		"authority": *authority, "reference": *reference,
	}, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "link refused (%d): %v\n", code, body["error"])
		explainPaused(code, body)
		return 1
	}

	path, err := writeEvidence(*dir, "link", *subject, body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "the link committed but the record did not: %v\n", err)
		return 1
	}
	fmt.Printf("%s -> %s\n", *subject, *master)
	if g := strs(body["group"]); len(g) > 0 {
		fmt.Printf("  one identity: %s\n", strings.Join(g, ", "))
	}
	fmt.Println("  existing ciphertext is unchanged; nothing was re-encrypted")
	fmt.Printf("  record: %s\n", path)
	return 0
}

// evidenceProxy is the outbound proxy as evidence records it: the redacted
// proxy URL, or nil (null) when none is in use.
var evidenceProxy any

// writeEvidence writes a record that will not overwrite an existing one.
//
// O_EXCL because two custodians acting on the same instruction must not
// silently produce one file: the second attempt failing is how anyone finds
// out that it happened twice.
//
// Every record names the outbound proxy the command reached the vault
// through, redacted, or null when there was none.
func writeEvidence(dir, verb, subject string, body map[string]any) (string, error) {
	if _, ok := body["proxy"]; !ok {
		body["proxy"] = evidenceProxy
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	safe := strings.NewReplacer(":", "_", "/", "_", string(os.PathSeparator), "_").Replace(subject)
	name := fmt.Sprintf("%s-%s-%s.json", verb, safe,
		time.Now().UTC().Format("20060102T150405.000Z"))
	path := filepath.Join(dir, name)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640) // #nosec G302 G304 -- an evidence record (no key material: the investigate record drops the key) that the operator's audit group may read; the name joins -evidence-dir with the verb, the subject with path separators replaced, and a timestamp, so it stays in that directory
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(body); err != nil {
		return "", err
	}
	return path, f.Sync()
}

type client struct {
	endpoint string
	cap      string
	token    string
	http     *http.Client
}

func (c *client) do(method, path string, payload any, restricted bool) (map[string]any, int, error) {
	var rdr io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.endpoint+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("content-type", "application/json")
	}
	if c.token == "" {
		return nil, 0, errors.New(APITokenEnv + " is required: the vault refuses every data call without it")
	}
	req.Header.Set("authorization", "Bearer "+c.token)
	if restricted {
		if c.cap == "" {
			return nil, 0, errors.New("this operation needs " + CapabilityEnv)
		}
		req.Header.Set("x-restricted-capability", c.cap)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("reaching the vault: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out, resp.StatusCode, nil
}

// explainPaused prints what the vault said about a 503. The vault sends one
// when it is overloaded or has no synchronous standby; both are worth retrying,
// and the detail and note say which it was and that nothing was changed.
func explainPaused(code int, body map[string]any) {
	if code != http.StatusServiceUnavailable {
		return
	}
	for _, k := range []string{"detail", "note"} {
		if s, ok := body[k].(string); ok && s != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", s)
		}
	}
	fmt.Fprintln(os.Stderr, "  temporary: run the same command again later")
}

func strs(v any) []string {
	xs, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func without(xs []string, drop string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x != drop {
			out = append(out, x)
		}
	}
	return out
}

func cmdDue(c *client, args []string) int {
	fs := flag.NewFlagSet("due", flag.ExitOnError)
	within := fs.Int("within", 30, "days ahead to report; 0 for every hold")
	_ = fs.Parse(args)

	path := "/v1/holds"
	if *within > 0 {
		path += fmt.Sprintf("?within_days=%d", *within)
	}
	body, code, err := c.do(http.MethodGet, path, nil, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "vault returned %d: %v\n", code, body["error"])
		return 1
	}
	holds, _ := body["holds"].([]any)
	if len(holds) == 0 {
		fmt.Println("nothing due")
		return 0
	}
	for _, h := range holds {
		m, _ := h.(map[string]any)
		state := "retained"
		if b, _ := m["expired"].(bool); b {
			state = "EXPIRED — sweepable"
		}
		fmt.Printf("%-28s %-10s until %s  %s\n",
			m["subject"], m["class"], firstTen(m["expires_at"]), state)
	}
	return 0
}

func cmdInvestigate(c *client, args []string) int {
	fs := flag.NewFlagSet("investigate", flag.ExitOnError)
	subject := fs.String("subject", "", "namespaced subject")
	authority := fs.String("authority", "", "who authorised this read, e.g. FIU")
	reference := fs.String("reference", "", "the investigation reference")
	dir := fs.String("evidence-dir", "erasure-evidence", "where records are written")
	_ = fs.Parse(args)
	if *subject == "" || *authority == "" || *reference == "" {
		fmt.Fprintln(os.Stderr,
			"-subject, -authority and -reference are all required: this read is recorded")
		return 2
	}

	body, code, err := c.do(http.MethodPost, "/v1/investigate", map[string]any{
		"subject": *subject, "authority": *authority, "reference": *reference,
	}, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "investigation refused (%d): %v\n", code, body["error"])
		explainPaused(code, body)
		return 1
	}

	// The key is not printed. A terminal is a place a key should never be, and
	// the record of the read is the point of the command rather than the key.
	redacted := map[string]any{}
	for k, v := range body {
		if k != "key" {
			redacted[k] = v
		}
	}
	path, err := writeEvidence(*dir, "investigate", *reference, redacted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "the read happened but the record did not: %v\n", err)
		return 1
	}
	fmt.Printf("%s: retained copy read under %s / %s\n", *subject, *authority, *reference)
	fmt.Printf("  key %v, class %v, retained until %s\n",
		body["key_id"], body["class"], firstTen(body["expires_at"]))
	fmt.Println("  the key was not printed; it is available to the authorised caller over the API")
	fmt.Printf("  record: %s\n", path)
	return 0
}

func cmdSweep(c *client, args []string) int {
	fs := flag.NewFlagSet("sweep", flag.ExitOnError)
	subject := fs.String("subject", "", "one subject, or empty for every expired copy")
	reason := fs.String("reason", "", "why this sweep is running")
	early := fs.Bool("early", false,
		"purge before the obligation expires; recorded as early, and needs a real reason")
	dir := fs.String("evidence-dir", "erasure-evidence", "where records are written")
	_ = fs.Parse(args)
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "-reason is required")
		return 2
	}
	if *early && *subject == "" {
		fmt.Fprintln(os.Stderr,
			"-early needs a -subject: vacating every obligation at once is not a sweep")
		return 2
	}

	body, code, err := c.do(http.MethodPost, "/v1/purge", map[string]any{
		"subject": *subject, "reason": *reason, "early": *early,
	}, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "purge refused (%d): %v\n", code, body["error"])
		explainPaused(code, body)
		return 1
	}
	purged, _ := body["purged"].([]any)
	if len(purged) == 0 {
		fmt.Println("nothing to purge")
		return 0
	}
	for _, p := range purged {
		m, _ := p.(map[string]any)
		note := ""
		if b, _ := m["early"].(bool); b {
			note = "  (EARLY — before the obligation expired)"
		}
		fmt.Printf("%-28s %-10s purged%s\n", m["subject"], m["class"], note)
	}
	path, err := writeEvidence(*dir, "sweep", fmt.Sprintf("%d", len(purged)), body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "the purge happened but the record did not: %v\n", err)
		return 1
	}
	fmt.Printf("  record: %s\n", path)
	return 0
}

// firstTen renders a timestamp as a date. A retention schedule is a calendar
// and nobody reads it to the second.
func firstTen(v any) string {
	s, _ := v.(string)
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

// checkEndpoint applies the link rule (core/link) to ARTIO_KEYRING_URI, and
// warns on stderr for an accepted plaintext loopback endpoint.
func checkEndpoint(endpoint string, flagAllow bool) error {
	allow, err := link.LoopbackHTTPAllowed(flagAllow)
	if err != nil {
		return err
	}
	plaintext, err := link.Check(EndpointEnv, endpoint, allow)
	if err != nil {
		return err
	}
	if plaintext {
		fmt.Fprintln(os.Stderr, "warning:", link.Warning(EndpointEnv))
	}
	return nil
}
