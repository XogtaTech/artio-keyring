package rangerkms

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
)

// Against a real Ranger KMS with Kerberos, TLS and Ranger's policies, which
// testenv/ranger.sh starts; dir is the one it wrote.
func TestLiveConformance(t *testing.T) {
	dir, url := os.Getenv("ARTIO_KEYRING_TEST_RANGER_DIR"), os.Getenv("ARTIO_KEYRING_TEST_RANGER_URL")
	if dir == "" {
		t.Skip("ARTIO_KEYRING_TEST_RANGER_DIR is not set; run `make test-ranger` in the repository")
	}
	kmstest.ClearEnv(t)
	t.Setenv("KRB5_CONFIG", filepath.Join(dir, "krb5.conf"))
	as := func(t *testing.T, principal, url, ca string) *Provider {
		t.Helper()
		t.Setenv("RANGER_KMS_URL", url)
		t.Setenv("RANGER_KMS_CACERT", ca)
		t.Setenv("RANGER_KMS_PRINCIPAL", principal+"@RANGER.TEST")
		t.Setenv("RANGER_KMS_KEYTAB", filepath.Join(dir, principal+".keytab"))
		p, err := New(kmstest.Secrets(nil))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := filepath.Join(dir, "ca.pem")
	ctx := context.Background()
	admin := as(t, "keyadmin", url, ca)
	run := fmt.Sprintf("conformance-%d", time.Now().UnixNano())
	create := func(name string, bits int) string {
		var out any
		if err := admin.do(ctx, http.MethodPost, "/v1/keys", nil, map[string]any{"name": name, "cipher": "AES/CTR/NoPadding", "length": bits}, &out); err != nil {
			t.Fatal(err)
		}
		return name
	}
	key, other, short := create(run+"-one", 256), create(run+"-two", 256), create(run+"-short", 128)

	custodian := as(t, "conformance-user", url, ca)
	kmstest.Run(t, kmstest.Fixture{
		Provider: custodian, Key: key, OtherKey: other, Denied: as(t, "conformance-denied", url, ca),
		RollOver: func(t *testing.T) {
			var out any
			if err := admin.do(ctx, http.MethodPost, "/v1/key/"+key, nil, map[string]any{}, &out); err != nil {
				t.Fatal(err)
			}
		},
		At: func(t *testing.T, url, ca string) kms.Provider { return as(t, "conformance-user", url, ca) },
	})

	// After the roll-over a new data key is under the new version.
	dk, err := custodian.Create(ctx, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dk.Sealed, key+"@1:") {
		t.Errorf("sealed under %.60s, want version 1", dk.Sealed)
	}
	if _, err := custodian.Create(ctx, short, ""); err == nil || !strings.Contains(err.Error(), "use a 256-bit key") {
		t.Errorf("a 128-bit key: err = %v", err)
	}
	// An identity the KDC does not know, and a KDC that is not there.
	wrong := as(t, "conformance-user", url, ca)
	wrong.user = "somebody-else"
	if _, err := wrong.Create(ctx, key, ""); err == nil || isUnavailable(err) {
		t.Errorf("an unknown principal: err = %v", err)
	}
	noKDC := as(t, "conformance-user", url, ca)
	conf := *noKDC.krb5
	conf.Realms = append(conf.Realms[:0:0], conf.Realms...)
	conf.Realms[0].KDC = []string{"127.0.0.1:1"}
	noKDC.krb5 = &conf
	if _, err := noKDC.Create(ctx, key, ""); !isUnavailable(err) {
		t.Errorf("no KDC: err = %v, want ErrUnavailable", err)
	}
}

func TestTheSealedFormMayNotNameAnotherKey(t *testing.T) {
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer srv.Close()
	p := simple(t, srv.URL)
	for _, sealed := range []string{"other@0:aXY:a2V5", "mine:aXY:a2V5", "mine@:aXY:a2V5", "mine@0/../../x:aXY:a2V5", "mine-other@0:aXY:a2V5", "@0:aXY:a2V5"} {
		if _, _, err := p.Open(context.Background(), "mine", sealed, ""); err == nil {
			t.Errorf("opened %q as a data key of the key mine", sealed)
		}
	}
	if asked {
		t.Error("the KMS was asked")
	}
}

// Ranger KMS answers a denied Generate EEK with a 500 that wraps the denial.
func TestADenialInsideA500IsARefusal(t *testing.T) {
	said := `{"RemoteException":{"message":"org.apache.hadoop.security.AccessControlException: User:x not allowed to do 'GENERATE_EEK' on 'mine'","exception":"IOException"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.Copy(w, strings.NewReader(said))
	}))
	defer srv.Close()
	p := simple(t, srv.URL)
	if _, err := p.Create(context.Background(), "mine", ""); err == nil || isUnavailable(err) || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("err = %v", err)
	}
	said = `{"RemoteException":{"message":"the database is down","exception":"IOException"}}`
	if _, err := p.Create(context.Background(), "mine", ""); !isUnavailable(err) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

func TestSettings(t *testing.T) {
	kmstest.ClearEnv(t)
	good := map[string]string{"RANGER_KMS_URL": "https://kms.example:9494/kms", "RANGER_KMS_PRINCIPAL": "keyring@EXAMPLE.TEST"}
	loose := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(loose, []byte{5, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, value, want string
	}{
		{"RANGER_KMS_URL", "", "RANGER_KMS_URL is required"},
		{"RANGER_KMS_URL", "http://kms.example:9292/kms", "https"},
		{"RANGER_KMS_PRINCIPAL", "", "are required"},
		{"RANGER_KMS_KEYTAB", loose, "mode 0644"},
		{"RANGER_KMS_SIMPLE_USER", "keyring", "one or the other"},
	} {
		for k, v := range good {
			t.Setenv(k, v)
		}
		t.Setenv(c.name, c.value)
		if _, err := New(kmstest.Secrets(nil)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s=%q: err = %v, want %q", c.name, c.value, err, c.want)
		}
		t.Setenv(c.name, "")
	}
	// A name that is only claimed, to a KMS that is not on this machine.
	t.Setenv("RANGER_KMS_URL", good["RANGER_KMS_URL"])
	t.Setenv("RANGER_KMS_PRINCIPAL", "")
	t.Setenv("RANGER_KMS_SIMPLE_USER", "keyring")
	if _, err := New(kmstest.Secrets(nil)); err == nil || !strings.Contains(err.Error(), "without proving it") {
		t.Errorf("simple mode: err = %v", err)
	}
}

func simple(t *testing.T, url string) *Provider {
	t.Helper()
	kmstest.ClearEnv(t)
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1")
	t.Setenv("RANGER_KMS_URL", url)
	t.Setenv("RANGER_KMS_SIMPLE_USER", "keyring")
	p, err := New(kmstest.Secrets(nil))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func isUnavailable(err error) bool { return errors.Is(err, kms.ErrUnavailable) }

// A login that failed, or was not waited for, holds the keytab's secret and may
// hold a ticket, so it is destroyed like one that was used.
func TestALoginIsDestroyedHoweverItEnds(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0") // a KDC that takes a connection and says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for what, kdc := range map[string]string{"no KDC": "127.0.0.1:1", "not waited for": silent.Addr().String()} {
		conf, err := config.NewFromString("[libdefaults]\n default_realm = TEST\n udp_preference_limit = 1\n[realms]\n TEST = {\n  kdc = " + kdc + "\n }\n")
		if err != nil {
			t.Fatal(err)
		}
		base, _ := url.Parse("https://127.0.0.1:1/kms")
		p := &Provider{client: http.DefaultClient, base: base, user: "u", realm: "TEST", krb5: conf, keytab: keytab.New()}
		login := client.NewWithKeytab(p.user, p.realm, p.keytab, p.krb5)
		p.login = login
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, _, err = p.Open(ctx, "k", "k@0:aXY:a2V5", "")
		cancel()
		if err == nil {
			t.Fatalf("%s: opened", what)
		}
		if what == "not waited for" {
			_ = silent.Close() // which ends the login that was left behind
		}
		p.leaving.Wait()
		if p.login != nil || login.Credentials.UserName() != "" {
			t.Errorf("%s: the Kerberos client of %q is still there", what, login.Credentials.UserName())
		}
	}
}

// Each part of the sealed form has one spelling, and the KMS is asked about no other.
func TestTheSealedFormHasOneSpelling(t *testing.T) {
	good, asked := "mine@0:"+strings.Repeat("AQ", 11)+":"+strings.Repeat("AQ", 21)+"A", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		_, _ = io.Copy(w, strings.NewReader(`{"material":"`+strings.Repeat("A", 43)+`"}`))
	}))
	defer srv.Close()
	p := simple(t, srv.URL)
	if _, _, err := p.Open(context.Background(), "mine", good, ""); err != nil || asked != 1 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
	for _, other := range []string{strings.Replace(good, "@0", "@00", 1), strings.Replace(good, "@0", "@-0", 1),
		good[:len(good)-1] + "B", strings.Replace(good, "Q:", "R:", 1), good + "\n", good + "="} {
		if _, _, err := p.Open(context.Background(), "mine", other, ""); err == nil {
			t.Errorf("opened %q", other)
		}
	}
	if asked != 1 {
		t.Errorf("the KMS was asked %d times", asked)
	}
}
