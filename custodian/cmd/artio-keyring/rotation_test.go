package main

import (
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The rotate command exists because one call to the vault moves a bounded
// number of keys. The estate is larger than any single call, so the command
// loops, and every interesting thing it can get wrong is a way of not
// stopping: spinning on rows it cannot move, or stopping early on rows it
// could have. These drive it against a vault that answers in a scripted way.

// vault serves /v1/rotate from a script, one entry per call, and records how
// many times it was asked.
type vault struct {
	t       *testing.T
	replies []reply
	calls   int
	batches []int
	kinds   []string
	places  []string
	// coverage is what GET /v1/rotation says.
	coverage string
}

type reply struct {
	code      int
	rewrapped int
	remaining int
	unopened  int
	place     string
	err       string
}

func (v *vault) start() *client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-restricted-capability"); got != "test-capability" {
			v.t.Errorf("rotate reached the vault without the capability, header was %q", got)
		}
		if r.Method == http.MethodGet {
			w.Header().Set("content-type", "application/json")
			_ = json.NewEncoder(w).Encode(json.RawMessage(cmp.Or(v.coverage, "{}")))
			return
		}
		var in struct {
			Kind  string `json:"kind"`
			From  int    `json:"from"`
			Batch int    `json:"batch"`
			Place string `json:"place"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		v.batches, v.kinds = append(v.batches, in.Batch), append(v.kinds, in.Kind)
		v.places = append(v.places, in.Place)

		if v.calls >= len(v.replies) {
			v.t.Errorf("the command made call %d with only %d scripted; it is looping",
				v.calls+1, len(v.replies))
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		next := v.replies[v.calls]
		v.calls++
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(next.code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rewrapped": next.rewrapped,
			"remaining": next.remaining,
			"from":      in.From,
			"error":     next.err,
			"unopened":  next.unopened,
			"place":     next.place,
		})
	}))
	v.t.Cleanup(srv.Close)
	return &client{token: "test-token", endpoint: srv.URL, cap: "test-capability", http: srv.Client()}
}

// authFile writes an authorization for the command to send. Its terms do not
// matter here — the vault verifies them, and these tests are about the loop —
// but its shape does: the command decodes it strictly.
func authFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorization.json")
	auth := `{"Request":{"Vault":"artio-keyring","From":1,"To":2},"Repository":"estate/keyring-ops",` +
		`"PullRequest":7,"Requester":"alice","Merged":true,"MergeCommit":"abc123","Approvals":[]}`
	if err := os.WriteFile(path, []byte(auth), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// quiet keeps the command's per-pass progress out of the test output and
// returns what it wrote to stderr, which is where it explains itself when it
// gives up. For a refusal that explanation is the behaviour worth pinning:
// the exit code alone cannot tell a refusal apart from any other failure.
func quiet(t *testing.T) func() string {
	t.Helper()
	savedOut, savedErr := os.Stdout, os.Stderr
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = devnull, w

	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()

	var stderr string
	var read bool
	t.Cleanup(func() {
		if !read {
			_ = w.Close()
			<-done
		}
		os.Stdout, os.Stderr = savedOut, savedErr
		_ = devnull.Close()
	})
	return func() string {
		if !read {
			read = true
			_ = w.Close()
			stderr = <-done
			os.Stdout, os.Stderr = savedOut, savedErr
			_ = devnull.Close()
		}
		return stderr
	}
}

func TestRotateLoopsUntilNothingRemains(t *testing.T) {
	quiet(t)
	// Three passes: the estate does not fit in one call, which is the whole
	// reason the loop exists.
	v := &vault{t: t, replies: []reply{
		{code: 200, rewrapped: 1000, remaining: 2000},
		{code: 200, rewrapped: 1000, remaining: 1000},
		{code: 200, rewrapped: 1000, remaining: 0},
	}}
	c := v.start()

	if got := cmdRotate(c, []string{"-from", "1", "-authorization", authFile(t)}); got != 0 {
		t.Fatalf("a rotation that finished exited %d, want 0", got)
	}
	if v.calls != 3 {
		t.Errorf("made %d calls, want 3: the loop should stop the pass that reports nothing remaining", v.calls)
	}
}

func TestRotateStopsWhenAPassMovesNothing(t *testing.T) {
	quiet(t)
	// Rows remain but none moved. They are locked by another rotation, or they
	// record a version this vault cannot open. Looping would spin forever
	// against a vault that keeps answering the same way, so the command has to
	// treat standing still as a reason to stop.
	v := &vault{t: t, replies: []reply{
		{code: 200, rewrapped: 500, remaining: 900},
		{code: 200, rewrapped: 0, remaining: 900},
	}}
	c := v.start()

	if got := cmdRotate(c, []string{"-from", "1", "-authorization", authFile(t)}); got != 1 {
		t.Fatalf("a stalled rotation exited %d, want 1", got)
	}
	if v.calls != 2 {
		t.Errorf("made %d calls, want 2: a pass that moves nothing ends the loop", v.calls)
	}
}

func TestRotateStopsOnRefusalWithoutRetrying(t *testing.T) {
	stderr := quiet(t)
	// A refused authorization is not a transient failure. Retrying it would
	// send an approval the vault has already rejected, repeatedly.
	v := &vault{t: t, replies: []reply{
		{code: http.StatusForbidden, err: "the approvals do not name the merge commit"},
	}}
	c := v.start()

	if got := cmdRotate(c, []string{"-from", "1", "-authorization", authFile(t)}); got != 1 {
		t.Fatalf("a refused rotation exited %d, want 1", got)
	}
	if v.calls != 1 {
		t.Errorf("made %d calls, want 1: a refusal is not retried", v.calls)
	}
	// The exit code cannot distinguish a refusal from an outage, and the two
	// need different responses from whoever is watching. The vault's reason is
	// the part that says which rule failed, so it has to survive to the
	// operator rather than being flattened into a status code.
	out := stderr()
	if !strings.Contains(out, "the approvals do not name the merge commit") {
		t.Errorf("the refusal did not carry the vault's reason; stderr was:\n%s", out)
	}
	if !strings.Contains(out, "refused") {
		t.Errorf("the refusal was not named as one, so it reads like an outage; stderr was:\n%s", out)
	}
}

func TestRotateBoundsEveryCall(t *testing.T) {
	quiet(t)
	// Each call has to stay small enough to answer inside a client timeout.
	// An unbounded call is what a rotation of a large estate fails as, and it
	// fails after doing the work, which is the expensive way to fail.
	v := &vault{t: t, replies: []reply{
		{code: 200, rewrapped: 20000, remaining: 5},
		{code: 200, rewrapped: 5, remaining: 0},
	}}
	c := v.start()

	if got := cmdRotate(c, []string{"-from", "1", "-batch", "20000", "-authorization", authFile(t)}); got != 0 {
		t.Fatalf("exited %d, want 0", got)
	}
	for pass, batch := range v.batches {
		if batch != 20000 {
			t.Errorf("pass %d asked for a batch of %d, want the bound of 20000 on every call",
				pass+1, batch)
		}
	}
}

func TestRotateRefusesWithoutAnAuthorization(t *testing.T) {
	// A rotation is approved before it runs. Without the approval the command
	// must not reach the vault at all — the check belongs on this side too, so
	// an operator finds out before anything is locked.
	v := &vault{t: t}
	c := v.start()

	if got := cmdRotate(c, []string{"-from", "1"}); got != 2 {
		t.Fatalf("rotate without -authorization exited %d, want 2", got)
	}
	if v.calls != 0 {
		t.Errorf("reached the vault %d times without an authorization, want 0", v.calls)
	}
}

func TestRotateRefusesWithoutASourceVersion(t *testing.T) {
	v := &vault{t: t}
	c := v.start()

	if got := cmdRotate(c, []string{"-authorization", authFile(t)}); got != 2 {
		t.Fatalf("rotate without -from exited %d, want 2", got)
	}
	if v.calls != 0 {
		t.Errorf("reached the vault %d times without -from, want 0", v.calls)
	}
}

func TestRotateRejectsAnAuthorizationThatIsNotJSON(t *testing.T) {
	v := &vault{t: t}
	c := v.start()
	path := filepath.Join(t.TempDir(), "authorization.json")
	if err := os.WriteFile(path, []byte("merged by someone, honest"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := cmdRotate(c, []string{"-from", "1", "-authorization", path}); got != 2 {
		t.Fatalf("exited %d, want 2", got)
	}
	if v.calls != 0 {
		t.Errorf("sent an unparseable authorization to the vault %d times, want 0", v.calls)
	}
}

// The authorization is Artio's own document, decoded strictly: a misspelt key
// is refused, naming it, before anything reaches the vault.
func TestRotateRefusesAMisspeltAuthorization(t *testing.T) {
	v := &vault{t: t}
	c := v.start()
	path := filepath.Join(t.TempDir(), "authorization.json")
	if err := os.WriteFile(path, []byte(`{"Repository":"estate/keyring-ops","Merged":true,"Aprovals":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := quiet(t)
	if got := cmdRotate(c, []string{"-from", "1", "-authorization", path}); got != 2 {
		t.Fatalf("exited %d, want 2", got)
	}
	if !strings.Contains(stderr(), "Aprovals") {
		t.Error("the refusal does not name the misspelt key")
	}
	if v.calls != 0 {
		t.Errorf("sent a misspelt authorization to the vault %d times, want 0", v.calls)
	}
}

// said runs a command and returns what it printed.
func said(t *testing.T, f func() int) (out string, code int) {
	t.Helper()
	saved := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code = f()
	os.Stdout = saved
	_ = w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), code
}

const copiesLeft = `{"current_version":2,"unwrappable_versions":[1,2],"keys_by_version":{"2":40},
	"restricted":{"current_version":2,"unwrappable_versions":[1,2],"keys_by_version":{"1":13}}}`

// Whoever reads that a version is finished with may hold both KEKs by that number.
func TestARotationSaysWhatTheOtherKEKStillHolds(t *testing.T) {
	for what, c := range map[string]struct{ coverage, want, never string }{
		"copies left":      {copiesLeft, "KEEP the restricted KEK version 1: 13 retained copies", ""},
		"nothing left":     {strings.Replace(copiesLeft, `{"1":13}`, `{"2":13}`, 1), "the operational KEK version 1", "KEEP"},
		"an older vault":   {`{"current_version":2}`, "KEEP every version of the restricted KEK", ""},
		"no vault answers": {"no JSON", "KEEP every version of the restricted KEK", ""},
	} {
		v := &vault{t: t, coverage: c.coverage, replies: []reply{{code: 200, rewrapped: 40}}}
		client, file := v.start(), authFile(t)
		out, code := said(t, func() int { return cmdRotate(client, []string{"-from", "1", "-authorization", file}) })
		if code != 0 || !strings.Contains(out, c.want) || (c.never != "" && strings.Contains(out, c.never)) {
			t.Errorf("%s: %d, %s", what, code, out)
		}
		if v.kinds[0] != "" { // an older vault refuses a field that it does not know
			t.Errorf("%s: the request names the kind %q", what, v.kinds[0])
		}
	}
	v := &vault{t: t, coverage: copiesLeft, replies: []reply{{code: 200, rewrapped: 13}}}
	client, file := v.start(), authFile(t)
	out, code := said(t, func() int {
		return cmdRotate(client, []string{"-kind", "restricted", "-from", "1", "-authorization", file})
	})
	if code != 0 || v.kinds[0] != "restricted" || !strings.Contains(out, "no row is under the restricted KEK version 1") || strings.Contains(out, "KEEP") {
		t.Errorf("the restricted kind: %d, %v, %s", code, v.kinds, out)
	}
	if out, _ := said(t, func() int { return cmdRotation(client, nil) }); !strings.Contains(out, "13 retained copies  (awaiting rotation)") {
		t.Errorf("the coverage does not have the copies: %s", out)
	}
	// Two that do not open: the rest is moved, and nothing says that the KEK can go.
	for _, kind := range []string{operational, restricted} {
		v = &vault{t: t, coverage: copiesLeft, replies: []reply{{code: 200, remaining: 32, unopened: 2, place: "p1"}, // damaged ones in front
			{code: 200, rewrapped: 20, remaining: 12, unopened: 2, place: "p2"},
			{code: http.StatusUnprocessableEntity, rewrapped: 10, remaining: 2, unopened: 2, err: "2 of them do not open"}}}
		client = v.start()
		stderr := quiet(t)
		out, code = said(t, func() int {
			return cmdRotate(client, []string{"-kind", kind, "-from", "1", "-authorization", file})
		})
		if all := out + stderr(); code != 1 || strings.Contains(all, "can be retired") || !strings.Contains(all, "10 keys (30 total)") ||
			!strings.Contains(all, "KEEP the "+kind+" KEK version 1") || !slices.Equal(v.places, []string{"", "p1", "p2"}) {
			t.Errorf("%s rows that do not open: %d, %s", kind, code, all)
		}
	}
	if code := cmdRotate(client, []string{"-kind", "both", "-from", "1", "-authorization", file}); code != 2 {
		t.Errorf("a kind that there is not: %d", code)
	}
}
