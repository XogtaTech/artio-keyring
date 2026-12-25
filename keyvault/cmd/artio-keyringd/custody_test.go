package main

import (
	"bytes"
	"context"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/core/subjectkey"
	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

const testVaultID = "11111111-2222-3333-4444-555555555555"

// memoryCustody is custody under a KMS that is in memory: nothing here depends
// on which one it is. deploy/testenv/kms.sh runs the daemon with real ones.
func memoryCustody() (*custody, *kmstest.Memory) {
	m := &kmstest.Memory{}
	return &custody{vaultID: testVaultID, keeper: &wrapped.Keeper{Provider: m, Name: "memory",
		Log: slog.New(slog.DiscardHandler), Keys: map[string]string{"operational": "op", "restricted": "res"}}}, m
}

func (c *custody) opener() kekOpener {
	return func(name string, raw []byte, version int, label string) (*subjectkey.KEK, error) {
		return c.open(context.Background(), name, raw, version, label)
	}
}

func wrapFor(t *testing.T, c *custody, kind string, version int, hexKEK string) string {
	t.Helper()
	var out bytes.Buffer
	b := wrapped.Binding{VaultID: testVaultID, Kind: kind, Version: version}
	if err := c.wrap(context.Background(), b, false, strings.NewReader(hexKEK+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

// The move from files, and a rotation, as the daemon loads them: wrapped files
// give the KEKs the hex files gave, current and prior.
func TestWrappedFilesGiveTheSameKEKs(t *testing.T) {
	c, m := memoryCustody()
	hexEnv := mapEnv{
		OperationalKEKEnv + "_FILE":      secretFile(t, kek3, 0o400),
		OperationalPriorKEKEnv + "_FILE": secretFile(t, "1:"+kek1+"\n2:"+kek2, 0o400),
	}
	was, err := kekSetFrom(hexEnv, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational", parseKEK)
	if err != nil {
		t.Fatal(err)
	}
	prior := "1:" + wrapFor(t, c, "operational", 1, kek1) + "\n2:" + wrapFor(t, c, "operational", 2, kek2)
	env := mapEnv{
		OperationalKEKEnv + "_FILE":      secretFile(t, wrapFor(t, c, "operational", 3, kek3), 0o400),
		OperationalPriorKEKEnv + "_FILE": secretFile(t, prior, 0o400),
	}
	now, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational", c.opener())
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{7}, 32)
	for v := 1; v <= 3; v++ {
		ct, err := was.KEK(v).Wrap("customer:1", dek)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := now.Unwrap("customer:1", v, ct); err != nil || !bytes.Equal(got, dek) {
			t.Errorf("version %d: a row wrapped before the move does not open: %v", v, err)
		}
	}
	// Two versions exchanged in the prior list.
	one, two := wrapFor(t, c, "operational", 1, kek1), wrapFor(t, c, "operational", 2, kek2)
	env[OperationalPriorKEKEnv+"_FILE"] = secretFile(t, "1:"+two+"\n2:"+one, 0o400)
	if _, err := kekSetFrom(env, OperationalKEKEnv, OperationalPriorKEKEnv, 3, "operational", c.opener()); err == nil {
		t.Error("loaded two prior KEKs under each other's version")
	}
	if m.Closed == 0 {
		t.Error("-wrap-kek kept its KMS login")
	}
}

// Under a KMS the standby's rule stands: it asks for nothing restricted.
func TestReadOnlyVaultNeverAsksTheKMSForTheRestrictedKEK(t *testing.T) {
	c, m := memoryCustody()
	file := secretFile(t, wrapFor(t, c, "restricted", 1, kek2), 0o400)
	m.Requests = 0
	if set, err := restrictedKEKFor(mapEnv{}, pgstore.RoleReadOnly, 1, c.opener()); err != nil || set != nil {
		t.Errorf("set %v, err %v", set, err)
	}
	if _, err := restrictedKEKFor(mapEnv{RestrictedKEKEnv + "_FILE": file}, pgstore.RoleReadOnly, 1, c.opener()); err == nil {
		t.Error("accepted a wrapped restricted KEK")
	}
	if m.Requests != 0 {
		t.Error("the KMS was asked")
	}
	if _, err := restrictedKEKFor(mapEnv{RestrictedKEKEnv + "_FILE": file}, pgstore.RolePrimary, 1, c.opener()); err != nil {
		t.Errorf("the primary: %v", err)
	}
}

func TestRewrapGivesTheSameKEK(t *testing.T) {
	c, _ := memoryCustody()
	form := wrapFor(t, c, "operational", 1, kek1)
	var out bytes.Buffer
	b := wrapped.Binding{VaultID: testVaultID, Kind: "operational", Version: 1}
	if err := c.wrap(context.Background(), b, true, strings.NewReader(form), &out); err != nil {
		t.Fatal(err)
	}
	again := strings.TrimSpace(out.String())
	if again == form {
		t.Error("the same wrapped form")
	}
	if _, err := c.open(context.Background(), "x", []byte(again), 1, "operational"); err != nil {
		t.Error(err)
	}
	if err := c.wrap(context.Background(), b, true, strings.NewReader(kek1), &out); err == nil {
		t.Error("-rewrap-kek took a KEK in the clear")
	}
}

func TestCustodyRefusals(t *testing.T) {
	ctx := context.Background()
	if _, err := newCustody(custodyFile, "transit/k", ""); err == nil {
		t.Error("-kms-key was accepted and would have been ignored")
	}
	if _, err := newCustody("hsm", "k", ""); err == nil {
		t.Error("an unknown custody was accepted")
	}
	file, err := newCustody(custodyFile, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.wrap(ctx, wrapped.Binding{}, false, strings.NewReader(kek1), &bytes.Buffer{}); err == nil {
		t.Error("wrapped with no KMS")
	}
	if _, err := file.open(ctx, OperationalKEKEnv, []byte(wrapped.Prefix+".operational.1.x.y.z"), 1, "operational"); err == nil || !strings.Contains(err.Error(), "-kek-custody") {
		t.Errorf("a wrapped KEK under file custody: err = %v, want it to name -kek-custody", err)
	}

	c, m := memoryCustody()
	delete(c.keeper.Keys, "restricted")
	if _, err := c.open(ctx, RestrictedKEKEnv, []byte("x"), 1, "restricted"); err == nil || !strings.Contains(err.Error(), "-kms-key-restricted") {
		t.Errorf("err = %v, want it to name -kms-key-restricted", err)
	}
	if _, err := c.open(ctx, OperationalKEKEnv, []byte(kek1), 1, "operational"); err == nil || !strings.Contains(err.Error(), "-wrap-kek") || strings.Contains(err.Error(), kek1) {
		t.Errorf("a KEK in the clear under a KMS: err = %v", err)
	}
	for _, bad := range []string{"", "zz", kek1[:10]} {
		if err := c.wrap(ctx, wrapped.Binding{VaultID: testVaultID, Kind: "operational", Version: 1}, false, strings.NewReader(bad), &bytes.Buffer{}); err == nil {
			t.Error("wrapped " + strconv.Quote(bad))
		}
	}
	if m.Requests != 0 {
		t.Error("the KMS was asked")
	}
}

// The hex files are destroyed on this answer, so everything but the same
// versions with the same keys is a refusal.
func TestMatchHexKEKs(t *testing.T) {
	c, _ := memoryCustody()
	op := func(v int, k string) string { return wrapFor(t, c, "operational", v, k) }
	file := func(body string) string { return secretFile(t, body, 0o400) }
	res := wrapFor(t, c, "restricted", 3, kek2)
	good := func() mapEnv {
		return mapEnv{
			OperationalKEKEnv + "_FILE":          file(op(3, kek3)),
			OperationalKEKEnv + "_HEX_FILE":      file(kek3 + "\n"),
			OperationalPriorKEKEnv + "_FILE":     file("1:" + op(1, kek1) + "\n2:" + op(2, kek2)),
			OperationalPriorKEKEnv + "_HEX_FILE": file("1:" + kek1 + ",2:" + kek2), // no newline
			RestrictedKEKEnv + "_FILE":           file(res),
			RestrictedKEKEnv + "_HEX_FILE":       file(kek2),
		}
	}
	proved := []pgstore.KEKCheck{{Kind: "operational", Version: 3, Rows: 5, Opened: 5, Sampled: true}}
	match := func(env mapEnv, checks []pgstore.KEKCheck) (string, error) {
		var out bytes.Buffer
		err := matchHexKEKs(env, pgstore.RolePrimary, 3, checks, c.opener(), &out)
		return out.String(), err
	}
	out, err := match(good(), proved)
	if err != nil || !strings.Contains(out, "operational: 3 wrapped") || !strings.Contains(out, "restricted: 1 wrapped") {
		t.Fatalf("the files a move leaves: %q, %v", out, err)
	}
	for what, change := range map[string]func(mapEnv){
		"wrapped file is garbage":         func(e mapEnv) { e[RestrictedKEKEnv+"_FILE"] = file("garbage") },
		"wrapped file is gone":            func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file(kek3) + ".gone" },
		"wrapped file is not configured":  func(e mapEnv) { delete(e, OperationalKEKEnv+"_FILE") },
		"another key under the version":   func(e mapEnv) { e[OperationalKEKEnv+"_FILE"] = file(op(3, kek1)) },
		"a prior version was not wrapped": func(e mapEnv) { e[OperationalPriorKEKEnv+"_FILE"] = file("1:" + op(1, kek1)) },
		"no prior was wrapped":            func(e mapEnv) { delete(e, OperationalPriorKEKEnv+"_FILE") },
		"a wrapped prior has no hex": func(e mapEnv) {
			e[OperationalPriorKEKEnv+"_HEX_FILE"] = file("1:" + kek1)
		},
		"another prior key": func(e mapEnv) {
			e[OperationalPriorKEKEnv+"_FILE"] = file("1:" + op(1, kek1) + "\n2:" + op(2, kek1))
		},
	} {
		env := good()
		change(env)
		out, err := match(env, proved)
		if err == nil {
			t.Errorf("%s: matched: %s", what, out)
		} else if strings.Contains(err.Error(), kek1) || strings.Contains(err.Error(), kek3) {
			t.Errorf("%s: the refusal holds a key", what)
		}
	}
	for what, check := range map[string]pgstore.KEKCheck{
		"not sampled":         {Kind: "operational", Version: 3},
		"only some rows open": {Kind: "operational", Version: 3, Rows: 5, Opened: 4, Sampled: true},
	} {
		if _, err := match(good(), []pgstore.KEKCheck{check}); err == nil {
			t.Errorf("%s: matched", what)
		}
	}
}
