package api

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/core/envelope"
	"github.com/xogtatech/artio-keyring/core/rotation"
	"github.com/xogtatech/artio-keyring/core/sealed"
	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/keyvault/reveal"
)

// Reading back what was written about someone who was linked. A person can
// hold several keys, their identifiers' own from before each link and the
// master's after it, and every value opens by every one of their names, under
// the key it carries the id of.

// written is one value, and every name of the person it is about.
type written struct {
	Names  []string `json:"names"`
	Value  string   `json:"value"`
	Plain  string   `json:"plain"`
	Erased bool     `json:"erased"`
}

// reader reads values back through every route that opens one.
type reader struct {
	h     http.Handler
	opts  Options
	store *pgstore.Store
	audit *syncBuffer
	who   string
	priv  hpke.PrivateKey
	pub   []byte
}

func newReader(t *testing.T, grant map[string]any) *reader {
	t.Helper()
	priv, pub := recipient(t)
	grant["recipients"] = []string{reveal.RecipientFingerprint(pub)}
	r := &reader{audit: &syncBuffer{}, who: workloadToken(t, "risk/kyc-review"), priv: priv, pub: pub}
	r.h, r.store = testServiceSized(t, 0, func(o *Options) {
		o.Reveal = policyWith(t, nil, nil, grant)
		o.Logger = slog.New(slog.NewJSONHandler(r.audit, nil))
		r.opts = *o
	})
	return r
}

func wideGrant() map[string]any {
	g := kycGrant()
	g["max_rows"], g["max_rows_per_request"], g["max_failed_rows"] = 100_000, 1_000, 100_000
	return g
}

// read returns the status each route gives, and requires that the ones that
// answer 200 answer plains.
func (r *reader) read(t *testing.T, subjects, values, plains []string) map[string]int {
	t.Helper()
	body := map[string]any{"subjects": subjects, "values": values}
	raw, _ := json.Marshal(body)
	got := map[string]int{}

	code, out := call(t, r.h, "POST", "/v1/decrypt", string(raw), "test-cap")
	got["decrypt"] = code
	if code == 200 && !slices.Equal(strs(t, out, "values"), plains) {
		t.Errorf("decrypt %v = %v, want %v", subjects, out["values"], plains)
	}

	body["purpose"], body["column"], body["class"] = "kyc-review", "raw.customer.email", "pii"
	code, out = revealCall(t, r.h, r.who, body)
	got["reveal"] = code
	if code == 200 && !slices.Equal(strs(t, out, "values"), plains) {
		t.Errorf("reveal %v = %v, want %v", subjects, out["values"], plains)
	}

	body["recipient_key"] = hex.EncodeToString(r.pub)
	w := exportCall(t, r.h, r.who, body)
	got["export"] = w.Code
	if w.Code == 200 {
		var rows []string
		if _, err := sealed.Open(bytes.NewReader(w.Body.Bytes()), r.priv, func(row []byte) error {
			var s string
			err := json.Unmarshal(row, &s)
			rows = append(rows, s)
			return err
		}); err != nil || !slices.Equal(rows, plains) {
			t.Errorf("export %v = %v (%v), want %v", subjects, rows, err, plains)
		}
	}
	return got
}

func (r *reader) want(t *testing.T, when string, status int, values []written) {
	t.Helper()
	for _, v := range values {
		for _, name := range v.Names {
			for route, code := range r.read(t, []string{name}, []string{v.Value}, []string{v.Plain}) {
				if code != status {
					t.Errorf("%s: %q read as %s through %s = %d, want %d", when, v.Plain, name, route, code, status)
				}
			}
		}
	}
	// And all of them in one request, each under another of its names.
	if status != http.StatusOK {
		return
	}
	var subjects, sealedValues, plains []string
	for i, v := range values {
		for j := range v.Names {
			subjects = append(subjects, v.Names[(i+j)%len(v.Names)])
			sealedValues = append(sealedValues, v.Value)
			plains = append(plains, v.Plain)
		}
	}
	for route, code := range r.read(t, subjects, sealedValues, plains) {
		if code != status {
			t.Errorf("%s: everything in one %s = %d, want %d", when, route, code, status)
		}
	}
}

func (r *reader) encrypt(t *testing.T, plain, subject, class string, names ...string) written {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"dataset": "raw.customer", "subjects": []string{subject},
		"values": []string{plain}, "retention_class": class})
	code, out := call(t, r.h, "POST", "/v1/encrypt", string(raw), "")
	if code != 200 {
		t.Fatalf("encrypting %q: %d %v", plain, code, out)
	}
	return written{Names: names, Plain: plain, Value: strs(t, out, "values")[0]}
}

func (r *reader) post(t *testing.T, path, body string) map[string]any {
	t.Helper()
	code, out := call(t, r.h, "POST", path, body, "test-cap")
	if code != 200 {
		t.Fatalf("%s %s: %d %v", path, body, code, out)
	}
	return out
}

func (r *reader) link(t *testing.T, subject, master string) {
	t.Helper()
	r.post(t, "/v1/link", fmt.Sprintf(`{"subject":%q,"master":%q,"authority":"MDM","reference":"M-1"}`, subject, master))
}

func (r *reader) erase(t *testing.T, subject string) {
	t.Helper()
	r.post(t, "/v1/erase", fmt.Sprintf(`{"subject":%q,"reason":"DSR-1"}`, subject))
}

// rotate moves every key to a new KEK version.
func (r *reader) rotate(t *testing.T, kek *subjectkey.KEK) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	from := kek.Version()
	next, err := subjectkey.NewKEK(raw, from+1, "operational")
	if err != nil {
		t.Fatal(err)
	}
	both, err := subjectkey.NewSet(kek, next)
	if err != nil {
		t.Fatal(err)
	}
	r.store.UseOperationalSet(both)
	const head = "9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"
	p, err := r.store.Rotate(context.Background(), from, rotation.Authorization{
		Request:    rotation.Request{From: from, To: from + 1},
		Repository: "xogtatech/keyring-ops", PullRequest: 41, Requester: "alice", Merged: true, MergeCommit: head,
		Approvals: []rotation.Approval{{Reviewer: "bob", Commit: head}, {Reviewer: "carol", Commit: head}},
	}, 2, 0, nil)
	if err != nil || p.Remaining != 0 || p.Rewrapped == 0 {
		t.Fatalf("rotating: %+v, %v", p, err)
	}
	// Only the new one from here: a value that still opens is under a key
	// that was moved.
	alone, err := subjectkey.NewSet(next)
	if err != nil {
		t.Fatal(err)
	}
	r.store.UseOperationalSet(alone)
}

func fixtureKEK(t *testing.T, label string) *subjectkey.KEK {
	t.Helper()
	raw := sha256.Sum256([]byte("artio-keyring fixture " + label))
	k, err := subjectkey.NewKEK(raw[:], 1, label)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Data v1.6.4 wrote, about people linked in every way, one of whom it left in
// pieces: every value opens by every name, before and after a rotation, until
// the person is erased. testdata/written_by_v1.6.4.go.txt is how it was made;
// v1.6.4 itself answers 500, 404 or 400 for most of it.
func TestEveryValueV164WroteOpensByEveryName(t *testing.T) {
	r := newReader(t, wideGrant())
	raw, err := os.ReadFile(filepath.Join("testdata", "written_by_v1.6.4.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Tables map[string]json.RawMessage
		Values []written
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	pool := statePool(t)
	for _, table := range []string{"subject", "identity_link", "dataset_sighting", "retained_copy", "erasure_event"} {
		tag, err := pool.Exec(context.Background(),
			`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`, $1::json)`,
			string(fixture.Tables[table]))
		if err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("loading %s: %d rows, %v", table, tag.RowsAffected(), err)
		}
	}
	if _, err := pool.Exec(context.Background(),
		`SELECT setval(pg_get_serial_sequence('erasure_event', 'id'), (SELECT max(id) FROM erasure_event))`); err != nil {
		t.Fatal(err)
	}
	op, restricted := fixtureKEK(t, "operational"), fixtureKEK(t, "restricted")
	opSet, err := subjectkey.NewSet(op)
	if err != nil {
		t.Fatal(err)
	}
	restrictedSet, err := subjectkey.NewSet(restricted)
	if err != nil {
		t.Fatal(err)
	}
	r.store, err = pgstore.New(pgstore.Options{Pool: pool, Operational: opSet, Restricted: restrictedSet,
		SkipRepGate: true, SkipRepReason: "single-node test database"})
	if err != nil {
		t.Fatal(err)
	}
	r.opts.Store = r.store
	r.h = Routes(r.opts)

	var live, erased []written
	names := map[string]bool{}
	for _, v := range fixture.Values {
		if v.Erased {
			erased = append(erased, v)
			continue
		}
		live = append(live, v)
		names[v.Names[0]] = true
	}
	if len(live) != 14 || len(erased) != 4 {
		t.Fatalf("the fixture holds %d live and %d erased values", len(live), len(erased))
	}
	r.want(t, "as v1.6.4 left it", 200, live)
	r.want(t, "erased by v1.6.4", 410, erased)

	// The copies it retained: the one it could not open after a link, and
	// the one it labelled with the wrong key's name.
	r.investigate(t, "held:5", live[len(live)-2])
	r.investigate(t, "MC:7", erased[3])
	r.investigate(t, "gone-held:7", erased[3])

	r.rotate(t, op)
	r.want(t, "after a rotation", 200, live)

	// Each person by the last of their names.
	for _, v := range live {
		if names[v.Names[0]] {
			names[v.Names[0]] = false
			r.erase(t, v.Names[len(v.Names)-1])
		}
	}
	r.want(t, "after the erasures", 410, append(live, erased...))
}

// investigate requires that name's retained copy opens v and is named by the
// key id v carries.
func (r *reader) investigate(t *testing.T, name string, v written) {
	t.Helper()
	out := r.post(t, "/v1/investigate", fmt.Sprintf(`{"subject":%q,"authority":"FIU","reference":"SAR-1"}`, name))
	dek, err := base64.StdEncoding.DecodeString(out["key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := envelope.Decrypt(dek, v.Value); err != nil || plain != v.Plain {
		t.Errorf("%s's retained copy does not open %q: %v", name, v.Plain, err)
	}
	if kid, _ := envelope.KeyID(v.Value); out["key_id"] != kid {
		t.Errorf("%s's retained copy is named %v, want %s", name, out["key_id"], kid)
	}
}

// The same through this release: links in several steps, a rotation between
// them, a hold, and then the erasure.
func TestALinkedPersonIsReadThenErasedByEveryName(t *testing.T) {
	r := newReader(t, wideGrant())
	kek := fixtureKEK(t, "operational")
	set, err := subjectkey.NewSet(kek)
	if err != nil {
		t.Fatal(err)
	}
	r.store.UseOperationalSet(set)

	everyone := []string{"a:1", "b:1", "c:1", "MC:1", "MC:2"}
	aBefore := r.encrypt(t, "a before", "a:1", "aml", everyone...)
	bBefore := r.encrypt(t, "b before", "b:1", "", everyone...)
	r.link(t, "a:1", "MC:1")
	r.link(t, "c:1", "MC:1") // never seen in a load
	underFirst := r.encrypt(t, "c under the first master", "c:1", "", everyone...)
	r.rotate(t, kek)
	r.link(t, "MC:1", "MC:2")
	r.link(t, "b:1", "MC:1") // whose identity is MC:2 now
	underLast := r.encrypt(t, "b under the last master", "b:1", "aml", everyone...)
	values := []written{aBefore, bBefore, underFirst, underLast}
	r.want(t, "linked", 200, values)

	stranger := r.encrypt(t, "a stranger's", "x:1", "", "x:1")
	for _, name := range everyone {
		for route, code := range r.read(t, []string{name}, []string{stranger.Value}, nil) {
			if code != 400 {
				t.Errorf("a stranger's value read as %s through %s = %d, want 400", name, route, code)
			}
		}
	}
	for _, v := range values {
		for route, code := range r.read(t, []string{"x:1"}, []string{v.Value}, nil) {
			if code != 400 {
				t.Errorf("%q read as a stranger through %s = %d, want 400", v.Plain, route, code)
			}
		}
	}

	r.erase(t, "c:1")
	r.want(t, "erased", 410, values)
	r.want(t, "a stranger, still", 200, []written{stranger})
	// Every key was under the hold, each reachable by the name it was for.
	r.investigate(t, "a:1", aBefore)
	r.investigate(t, "b:1", bBefore)
	r.investigate(t, "MC:1", underFirst)
	r.investigate(t, "MC:2", underLast)
	r.investigate(t, "c:1", underLast) // no key of its own: the shared one
}

// A subject nobody knows is 404, and so is one that is linked to somebody but
// whose person has never held a key.
func TestAnUnknownSubjectIsNotFoundWhateverItIsLinkedTo(t *testing.T) {
	r := newReader(t, wideGrant())
	v := r.encrypt(t, "v", "x:1", "", "x:1")
	r.link(t, "keyless:1", "MC:9")
	for _, name := range []string{"nobody:1", "keyless:1", "MC:9"} {
		for route, code := range r.read(t, []string{name}, []string{v.Value}, nil) {
			if code != 404 {
				t.Errorf("%s through %s = %d, want 404", name, route, code)
			}
		}
	}
}

// A grant is charged by the value, whichever names a request uses for a
// person, and gets back what was not revealed. The audit line counts the
// values and the names the caller sent.
func TestAGrantIsChargedByTheValueForALinkedPerson(t *testing.T) {
	grant := kycGrant()
	grant["max_rows"] = 5
	r := newReader(t, grant)
	before := r.encrypt(t, "before", "a:1", "", "a:1", "MC:1")
	r.link(t, "a:1", "MC:1")
	after := r.encrypt(t, "after", "a:1", "", "a:1", "MC:1")
	stranger := r.encrypt(t, "theirs", "x:1", "", "x:1")

	reveal := func(subjects []string, values ...written) int {
		t.Helper()
		body := map[string]any{"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii", "subjects": subjects}
		sealed := []string{}
		for _, v := range values {
			sealed = append(sealed, v.Value)
		}
		body["values"] = sealed
		code, _ := revealCall(t, r.h, r.who, body)
		return code
	}
	if code := reveal([]string{"a:1", "MC:1", "a:1"}, before, before, after); code != 200 {
		t.Fatalf("three values = %d", code)
	}
	lines := revealLines(t, r.audit.String())
	last := lines[len(lines)-1]
	if last["requested"] != float64(3) || last["returned"] != float64(3) || last["distinct"] != float64(2) || last["outcome"] != "allowed" {
		t.Errorf("audit line = %v, want 3 requested, 3 returned, 2 distinct, allowed", last)
	}
	if strings.Contains(r.audit.String(), `"msg":"reveal"`) && (strings.Contains(fmt.Sprint(last), "MC:1") || strings.Contains(fmt.Sprint(last), "a:1")) {
		t.Error("the audit line names a subject")
	}
	// Two left of five. A request that fails gives its values back.
	if code := reveal([]string{"a:1", "MC:1"}, before, stranger); code != 400 {
		t.Errorf("with a stranger's value = %d, want 400", code)
	}
	if code := reveal([]string{"MC:1", "a:1"}, before, after); code != 200 {
		t.Errorf("the last two = %d, want 200", code)
	}
	if code := reveal([]string{"MC:1"}, after); code != 403 {
		t.Errorf("a sixth value = %d, want 403", code)
	}
}

// An erasure of the master waits for a reveal that named only the alias, and
// was reading the master's key.
func TestAnErasureWaitsForARevealUnderAnotherName(t *testing.T) {
	r := newReader(t, wideGrant())
	r.link(t, "a:1", "MC:1")
	v := r.encrypt(t, "v", "a:1", "", "a:1", "MC:1")

	done := make(chan error, 1)
	afterRevealResolve = func() {
		afterRevealResolve = nil
		go func() {
			_, err := r.store.Shred(context.Background(), "MC:1", "DSR-1")
			done <- err
		}()
		pool := statePool(t)
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			var n int
			if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
				WHERE wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE'`).Scan(&n); err == nil && n > 0 {
				return
			}
			select {
			case err := <-done:
				t.Errorf("the erasure did not wait for the reveal: %v", err)
				done <- err
				return
			default:
			}
		}
		t.Error("the erasure neither waited nor finished")
	}
	defer func() { afterRevealResolve = nil }()
	body := map[string]any{"purpose": "kyc-review", "column": "raw.customer.email", "class": "pii",
		"subjects": []string{"a:1"}, "values": []string{v.Value}}
	if code, out := revealCall(t, r.h, r.who, body); code != 200 {
		t.Errorf("the reveal in flight = %d %v, want 200", code, out)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.want(t, "erased", 410, []written{v})
}
