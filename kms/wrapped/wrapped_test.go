package wrapped

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

const (
	vaultA = "11111111-2222-3333-4444-555555555555"
	vaultB = "66666666-7777-8888-9999-000000000000"
)

var (
	key = []byte("0123456789abcdef0123456789abcdef")
	op1 = Binding{VaultID: vaultA, Kind: "operational", Version: 1}
	ctx = context.Background()

	places = map[string]string{"operational": "place1", "restricted": "place2"}

	pins = Pins{Approver: pin(1), Previous: pin(2), Move: "m1"}
)

func pin(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func keeper(t *testing.T) (*Keeper, *kmstest.Memory, *bytes.Buffer) {
	t.Helper()
	was, wasTry := waits, try
	waits = make([]time.Duration, len(was))
	t.Cleanup(func() { waits, try = was, wasTry })
	m, log := &kmstest.Memory{}, &bytes.Buffer{}
	return &Keeper{Provider: m, Name: "memory", Log: slog.New(slog.NewTextHandler(log, nil)),
		Keys: map[string]string{"operational": "key/one", "restricted": "key/two"}, Places: places}, m, log
}

func wrap(t *testing.T, k *Keeper, b Binding) string {
	t.Helper()
	form, err := k.Wrap(ctx, b, pins, key)
	if err != nil {
		t.Fatal(err)
	}
	return form
}

// relabel gives a stored key the fields in the clear of another binding, as
// someone swapping two files would.
func relabel(form string, to Binding) string {
	f := strings.SplitN(form, ".", 10)
	return strings.Join([]string{Prefix, to.Kind, strconv.Itoa(to.Version), to.VaultID, f[4], f[5], f[6], f[7], f[8], f[9]}, ".")
}

func TestRoundTrip(t *testing.T) {
	k, _, log := keeper(t)
	form := wrap(t, k, op1)
	if strings.ContainsAny(form, ", \n") || strings.Contains(form, string(key)) {
		t.Fatalf("unusable stored form %q", form)
	}
	got, err := k.Open(ctx, op1, form)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("open: %v", err)
	}
	for _, want := range []string{"op=wrap", "op=open", "kms_key=key/one", "outcome=ok", "kms_request_id=memory-2", "version=1"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log has no %q:\n%s", want, log)
		}
	}
	if strings.Contains(log.String(), string(key)) || strings.Contains(log.String(), form) {
		t.Error("the log holds the key or its stored form")
	}
}

// A stored key opens as what it was wrapped as, even when the fields in the
// clear are rewritten to match, and whether or not the KMS checks the context.
func TestSwappedKeysAreRefused(t *testing.T) {
	for _, ignores := range []bool{false, true} {
		k, m, _ := keeper(t)
		m.IgnoresAAD = ignores
		k.Keys["restricted"] = k.Keys["operational"] // the worst case: one KMS key for both
		k.Places = map[string]string{"operational": "place1", "restricted": "place1"}
		form := wrap(t, k, op1)
		for what, as := range map[string]Binding{
			"another vault":   {VaultID: vaultB, Kind: "operational", Version: 1},
			"another kind":    {VaultID: vaultA, Kind: "restricted", Version: 1},
			"another version": {VaultID: vaultA, Kind: "operational", Version: 2},
		} {
			if _, err := k.Open(ctx, as, form); !errors.Is(err, ErrBinding) {
				t.Errorf("%s: err = %v, want ErrBinding", what, err)
			}
			got, err := k.Open(ctx, as, relabel(form, as))
			if err == nil || got != nil {
				t.Errorf("%s, relabelled (KMS ignores the context: %v): opened", what, ignores)
			}
			if ignores && !errors.Is(err, ErrBinding) {
				t.Errorf("%s: err = %v, want ErrBinding from our own seal", what, err)
			}
		}
		// The sealed key of one file with the data key of another.
		a, b := strings.SplitN(form, ".", 10), strings.SplitN(wrap(t, k, op1), ".", 10)
		a[9] = b[9]
		if _, err := k.Open(ctx, op1, strings.Join(a, ".")); !errors.Is(err, ErrBinding) {
			t.Errorf("mixed: err = %v, want ErrBinding", err)
		}
	}
}

func TestDamageIsRefused(t *testing.T) {
	k, _, _ := keeper(t)
	form := wrap(t, k, op1)
	for i := len(Prefix); i < len(form); i++ {
		c := byte('A')
		if form[i] == c {
			c = 'B'
		}
		if got, err := k.Open(ctx, op1, form[:i]+string(c)+form[i+1:]); err == nil && !bytes.Equal(got, key) {
			t.Fatalf("byte %d changed: opened to another key", i)
		} else if err == nil && i < len(form)-2 { // the last characters of base64 have spare bits
			t.Fatalf("byte %d (%c) changed: opened", i, form[i])
		}
	}
}

func TestAKeyInTheClearIsRefusedAndNotEchoed(t *testing.T) {
	k, m, log := keeper(t)
	const clearKey = "000102030405060708090a0b0c0d0e0f"
	_, err := k.Open(ctx, op1, clearKey)
	if !errors.Is(err, ErrNotWrapped) || strings.Contains(err.Error()+log.String(), clearKey) {
		t.Errorf("err = %v, log %s", err, log)
	}
	if m.Requests != 0 {
		t.Error("the KMS was asked")
	}
}

func TestTheConfiguredKMSKeyIsTheOneUsed(t *testing.T) {
	k, _, _ := keeper(t)
	form := wrap(t, k, op1)
	k.Keys["operational"] = "key/other"
	if _, err := k.Open(ctx, op1, form); err == nil {
		t.Error("opened with another KMS key configured")
	}
	delete(k.Keys, "operational")
	if _, err := k.Open(ctx, op1, form); err == nil || !strings.Contains(err.Error(), "operational") {
		t.Errorf("err = %v, want it to name the kind with no KMS key", err)
	}
}

func TestBindingsAreChecked(t *testing.T) {
	k, m, _ := keeper(t)
	for _, bad := range []Binding{
		{VaultID: "", Kind: "operational", Version: 1},
		{VaultID: vaultA + " kind=restricted", Kind: "operational", Version: 1},
		{VaultID: vaultA, Kind: "operational version=9", Version: 1},
		{VaultID: vaultA, Kind: "", Version: 1},
		{VaultID: vaultA, Kind: "operational", Version: 0},
	} {
		if _, err := k.Wrap(ctx, bad, pins, key); err == nil {
			t.Errorf("wrapped for %+v", bad)
		}
	}
	if m.Requests != 0 {
		t.Error("the KMS was asked")
	}
}

// A KMS that does not answer is asked again; one that refuses is not, and one
// that stays away is given up on.
func TestRetries(t *testing.T) {
	most := len(waits) + 1
	down, refusal := kms.Unavailable(errors.New("connection refused")), errors.New("permission denied")
	for _, c := range []struct {
		name     string
		err      error
		failures int
		tries    int
		opens    bool
	}{
		{"back after two", down, 2, 3, true},
		{"down throughout", down, -1, most, false},
		{"refused", refusal, -1, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, m, _ := keeper(t)
			form := wrap(t, k, op1)
			m.Requests, m.Err, m.Failures = 0, c.err, c.failures
			got, err := k.Open(ctx, op1, form)
			if (err == nil) != c.opens || c.opens && !bytes.Equal(got, key) {
				t.Errorf("err = %v", err)
			}
			if m.Requests != c.tries {
				t.Errorf("%d tries, want %d", m.Requests, c.tries)
			}
		})
	}
	// The caller's deadline ends it all, the waits too.
	k, m, _ := keeper(t)
	waits = []time.Duration{time.Hour}
	m.Err, m.Failures = down, -1
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := k.Wrap(short, op1, pins, key); err == nil || short.Err() == nil {
		t.Errorf("err = %v before the deadline", err)
	}
}

func TestRewrapAndClose(t *testing.T) {
	k, m, _ := keeper(t)
	form := wrap(t, k, op1)
	again, err := k.Rewrap(ctx, op1, form)
	if err != nil || again == form {
		t.Fatalf("rewrap: %v", err)
	}
	if got, err := k.Open(ctx, op1, again); err != nil || !bytes.Equal(got, key) {
		t.Errorf("open: %v", err)
	}
	if k.Close(ctx); m.Closed != 1 {
		t.Error("the provider was not closed")
	}
}

// The pins say who may move the vault, so they cannot be edited, dropped or mixed,
// and a key without any is refused.
func TestPinsAreHeld(t *testing.T) {
	k, m, _ := keeper(t)
	m.IgnoresAAD = true // nothing may rest on the KMS
	form := wrap(t, k, op1)
	if _, err := k.Open(ctx, op1, form); err != nil || k.Pins() != pins {
		t.Fatalf("%v, pins %v", err, k.Pins())
	}
	edit := func(field int, to string) string {
		f := strings.SplitN(form, ".", 10)
		f[field] = to
		return strings.Join(f, ".")
	}
	fresh := func() *Keeper { return &Keeper{Provider: m, Name: "memory", Log: k.Log, Keys: k.Keys, Places: places} }
	for what, f := range map[string]string{
		"another approver": edit(4, pin(9)), "no approver": edit(4, ""), "another place": edit(5, "place9"), "no place": edit(5, ""), "another previous": edit(6, pin(9)),
		"the previous dropped": edit(6, ""), "another move": edit(7, "m2"), "the move dropped": edit(7, ""), "the unpinned form": "artio-wrapped-key-v1.operational.1." + vaultA + ".x.y",
	} {
		if _, err := fresh().Open(ctx, op1, f); err == nil {
			t.Errorf("%s: opened", what)
		}
	}
	other := fresh()
	mixed, err := other.Wrap(ctx, Binding{VaultID: vaultA, Kind: "operational", Version: 2}, Pins{Approver: pin(9)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Open(ctx, Binding{VaultID: vaultA, Kind: "operational", Version: 2}, mixed); !errors.Is(err, ErrPins) {
		t.Errorf("a set with two approvers: err = %v", err)
	}
	if _, err := k.Wrap(ctx, op1, Pins{Approver: pin(9)}, key); !errors.Is(err, ErrPins) {
		t.Errorf("wrapped beside keys of another approver: err = %v", err)
	}
	if _, err := fresh().Wrap(ctx, op1, Pins{}, key); err == nil {
		t.Error("wrapped for no approver")
	}
	// A key made after the previous KMS was retired does not name it, and may be beside
	// ones that do, whichever is opened first. Another move's may not.
	op2 := Binding{VaultID: vaultA, Kind: "operational", Version: 2}
	later, err := fresh().Wrap(ctx, op2, Pins{Approver: pin(1)}, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][2]Binding{{op1, op2}, {op2, op1}} {
		both := fresh()
		for _, b := range order {
			if _, err := both.Open(ctx, b, map[Binding]string{op1: form, op2: later}[b]); err != nil {
				t.Errorf("a set with and without its previous KMS: %v", err)
			}
		}
		if both.Pins() != pins {
			t.Errorf("its pins are %v", both.Pins())
		}
		if _, err := both.Wrap(ctx, op2, Pins{Approver: pin(1), Previous: pin(2), Move: "m2"}, key); !errors.Is(err, ErrPins) {
			t.Errorf("a key of another move beside them: err = %v", err)
		}
	}
	again, err := k.Rewrap(ctx, op1, form)
	if err != nil {
		t.Fatal(err)
	}
	if r := fresh(); again == form {
		t.Error("the same form")
	} else if _, err := r.Open(ctx, op1, again); err != nil || r.Pins() != pins {
		t.Errorf("wrapped again: %v, pins %v", err, r.Pins())
	}
}

// Settings that name another place do not open a key, and that place is not asked.
func TestAnotherPlaceIsNotAsked(t *testing.T) {
	k, m, _ := keeper(t)
	form := wrap(t, k, op1)
	k.Places = map[string]string{"operational": "relay"}
	m.Requests = 0
	if _, err := k.Open(ctx, op1, form); !errors.Is(err, ErrPlace) {
		t.Errorf("err = %v, want ErrPlace", err)
	}
	if m.Requests != 0 {
		t.Error("it was asked")
	}
}

// A stored key has one spelling: sets are compared by a digest of what is written.
func TestAStoredKeyHasOneSpelling(t *testing.T) {
	k, _, _ := keeper(t)
	form := wrap(t, k, op1)
	if _, err := k.Open(ctx, op1, form); err != nil {
		t.Fatal(err)
	}
	for _, other := range kmstest.Spellings(form) {
		if _, err := k.Open(ctx, op1, other); err == nil {
			t.Errorf("opened as %q", other)
		}
	}
	for _, other := range kmstest.Spellings(pin(1)) {
		if b, _ := base64.RawURLEncoding.DecodeString(other); IsPin(other) && bytes.Equal(b, bytes.Repeat([]byte{1}, 32)) {
			t.Errorf("%q is a pin, and the same one", other)
		}
	}
}
