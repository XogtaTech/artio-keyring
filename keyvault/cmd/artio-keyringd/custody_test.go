package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/hygiene"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/kms/set"
)

// What a set is, and how it changes, is tested in kms/set. deploy/testenv/kms.sh runs
// this program with a real KMS, a move and a switch.

// The hex files are destroyed on the comparison, and made into a set by init, so both
// read every version there is, and give no key away when they refuse.
func TestHexKEKsAreAllRead(t *testing.T) {
	file := func(body string) string { return secretFile(t, body, 0o400) }
	good := func() mapEnv {
		return mapEnv{
			OperationalKEKEnv + "_FILE":      file(kek3 + "\n"),
			OperationalPriorKEKEnv + "_FILE": file("1:" + kek1 + ",2:" + kek2), // no newline
			RestrictedKEKEnv + "_FILE":       file(kek2),
		}
	}
	both := []string{operational, restricted}
	keys, err := hexKEKs(good(), 3, both)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 4 || keys[set.Key{Kind: operational, Version: 2}] == nil || keys[set.Key{Kind: restricted, Version: 3}] == nil {
		t.Errorf("read %d KEKs", len(keys))
	}
	for what, change := range map[string]func(mapEnv){
		"a file that is gone":       func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file(kek3) + ".gone" },
		"a KEK not configured":      func(e mapEnv) { delete(e, RestrictedKEKEnv+"_FILE") },
		"a version twice":           func(e mapEnv) { e[OperationalPriorKEKEnv+"_FILE"] = file("3:" + kek1) },
		"half a KEK":                func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file(kek3[:20]) },
		"not hex":                   func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file("zz" + kek3[2:]) },
		"a wrapped KEK":             func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file("artio-wrapped-key-v2.operational.3") },
		"a prior list with no hex":  func(e mapEnv) { e[OperationalPriorKEKEnv+"_FILE"] = file(kek1) },
		"a prior version, no digit": func(e mapEnv) { e[OperationalPriorKEKEnv+"_FILE"] = file("x:" + kek1) },
	} {
		env := good()
		change(env)
		_, err := hexKEKs(env, 3, both)
		if err == nil {
			t.Errorf("%s: read", what)
		} else if strings.Contains(err.Error(), kek1) || strings.Contains(err.Error(), kek3) {
			t.Errorf("%s: the refusal holds a key", what)
		}
	}
}

func TestHexBesideASetIsRefused(t *testing.T) {
	if err := refuseHexBesideSet(mapEnv{}); err != nil {
		t.Error(err)
	}
	for _, name := range []string{OperationalKEKEnv, OperationalPriorKEKEnv + "_FILE", RestrictedKEKEnv + "_FILE"} {
		if err := refuseHexBesideSet(mapEnv{name: "x"}); err == nil {
			t.Errorf("%s was accepted and would have been ignored", name)
		}
	}
}

// An operator keeps or replaces a KEK by these lines: one that opens nothing is not one that opens some.
func TestWhatIsSaidOfAKEK(t *testing.T) {
	was := logger
	t.Cleanup(func() { logger = was })
	for want, check := range map[string]pgstore.KEKCheck{
		"level=ERROR msg=\"kek check: opens NONE of the rows": {Kind: operational, Version: 3, Rows: 5, Sampled: true},
		"level=WARN msg=\"kek check: opens SOME of the rows":  {Kind: operational, Version: 3, Rows: 5, Opened: 4, Sampled: true},
		"level=ERROR msg=\"kek check: NOT CHECKED, as none":   {Kind: operational, Version: 1, Rows: 5, Sampled: true, LeftBehind: true},
		"level=WARN msg=\"kek check: NOT CHECKED, the rows":   {Kind: operational, Version: 3},
		"level=INFO msg=\"kek check: no row":                  {Kind: operational, Version: 3, Sampled: true},
		"level=INFO msg=\"kek check: opens rows":              {Kind: operational, Version: 3, Rows: 5, Opened: 5, Sampled: true},
	} {
		var said bytes.Buffer
		logger = slog.New(slog.NewTextHandler(&said, nil))
		reportKEKChecks([]pgstore.KEKCheck{check})
		if !strings.Contains(said.String(), want) || strings.Count(said.String(), "\n") != 1 {
			t.Errorf("of %+v it says %s, want %s", check, said.String(), want)
		}
	}
}

// Rows that did not prove a KEK are a reason to keep its hex file, before a KMS is asked.
func TestMatchNeedsTheRows(t *testing.T) {
	for what, check := range map[string]pgstore.KEKCheck{
		"not sampled":         {Kind: operational, Version: 3},
		"only some rows open": {Kind: operational, Version: 3, Rows: 5, Opened: 4, Sampled: true},
	} {
		var out bytes.Buffer
		err := matchHexKEKs(context.Background(), mapEnv{}, t.TempDir(), pgstore.RolePrimary, 3, []pgstore.KEKCheck{check}, &out)
		if err == nil || !strings.Contains(err.Error(), "not proved by the rows") {
			t.Errorf("%s: err = %v", what, err)
		}
	}
}

// Everything but the same versions with the same keys is a refusal.
func TestSameKEKs(t *testing.T) {
	k := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	good := func() set.Keys {
		return set.Keys{{Kind: operational, Version: 1}: k(1), {Kind: operational, Version: 2}: k(2), {Kind: restricted, Version: 2}: k(3)}
	}
	if v, err := sameKEKs(good(), good()); err != nil || len(v[operational]) != 2 || len(v[restricted]) != 1 {
		t.Errorf("the same: %v, %v", v, err)
	}
	for what, change := range map[string]func(set.Keys){
		"another key":        func(s set.Keys) { s[set.Key{Kind: operational, Version: 1}] = k(9) },
		"a version missing":  func(s set.Keys) { delete(s, set.Key{Kind: operational, Version: 1}) },
		"a version too many": func(s set.Keys) { s[set.Key{Kind: restricted, Version: 3}] = k(4) },
		"two exchanged": func(s set.Keys) {
			s[set.Key{Kind: operational, Version: 1}], s[set.Key{Kind: operational, Version: 2}] = k(2), k(1)
		},
	} {
		sealed := good()
		change(sealed)
		if _, err := sameKEKs(good(), sealed); err == nil {
			t.Errorf("%s: the same", what)
		}
	}
}

// While the hex files may be there, whoever has them has the KEKs, and an approver's
// signature would be asked for nothing. That holds on the host, whatever calls this.
func TestNoMoveWhileTheHexFilesMayBeThere(t *testing.T) {
	args := []string{"request-switch", "-base", t.TempDir(), "-dev-allow-unprotected-memory", "-kms", "vault-transit",
		"-kms-key", "operational=transit/a", "-kms-key", "restricted=transit/b"}
	// Where memory can be locked it has to be, whatever that flag says. deploy/testenv/kms-switch.sh
	// asks the real program there.
	if _, err := hygiene.MustApply(true); err != nil {
		t.Skip(err)
	}
	err := keySetCommand(t.Context(), args)
	if err == nil || !strings.Contains(err.Error(), "hex files") || !strings.Contains(err.Error(), "key-set forgotten") {
		t.Errorf("err = %v", err)
	}
}

// It is recorded on the operator's word, but not against what can be seen.
func TestTheHexFilesAreStillHere(t *testing.T) {
	there := secretFile(t, strings.Repeat("ab", 32), 0o400)
	for name, env := range map[string]mapEnv{
		"a file":            {OperationalKEKEnv + "_FILE": there},
		"a prior one":       {RestrictedPriorKEKEnv + "_FILE": there},
		"a KEK itself":      {RestrictedKEKEnv: strings.Repeat("ab", 32)},
		"a name of no file": {OperationalKEKEnv + "_FILE": there + ".gone"},
	} {
		if err := hexIsThere(env); err == nil || strings.Contains(err.Error(), "abab") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := hexIsThere(mapEnv{OperationalKEKEnv + "_FILE": ""}); err != nil {
		t.Error(err)
	}
}

// A KEK that rows need and that is not here is an error for whoever asks, with what it is.
func TestAMissingKEKIsNamed(t *testing.T) {
	missing := []pgstore.MissingKEK{{Kind: restricted, Version: 1, Rows: 13}, {Kind: operational, Version: 2}}
	err := reportMissingKEKs(missing, nil, false)
	if err == nil || !strings.Contains(err.Error(), "13 rows under the restricted KEK version 1") || !strings.Contains(err.Error(), "rows under the operational KEK version 2") {
		t.Errorf("err = %v", err)
	}
	if err := reportMissingKEKs(nil, []string{restricted}, true); err == nil {
		t.Error("what could not be read passes for nothing missing")
	}
	if err := reportMissingKEKs(nil, nil, true); err != nil {
		t.Error(err)
	}
}
