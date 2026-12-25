package gcpkms

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/kmstest/cloudfake"
)

const custodian, denied = "custodian@my-project.iam.gserviceaccount.com", "denied@my-project.iam.gserviceaccount.com"

// newAt is a provider for the Cloud KMS at url, with a credential file or a
// supplied token.
func newAt(t *testing.T, ring, url, ca, file, token string) *Provider {
	t.Helper()
	if strings.Contains(url, "127.0.0.1") {
		t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // a KMS on this machine is for tests alone
	}
	t.Setenv("GOOGLE_KMS_KEY_RING", ring)
	t.Setenv("GOOGLE_KMS_ENDPOINT", url)
	t.Setenv("GOOGLE_KMS_CACERT", ca)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", file)
	p, err := New(kmstest.Secrets(map[string]string{"GOOGLE_KMS_ACCESS_TOKEN": token}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fake(t *testing.T) *cloudfake.Google {
	kmstest.ClearEnv(t)
	g := cloudfake.NewGoogle(t)
	for _, key := range []string{"one", "two"} {
		g.AddKey(key)
		g.Allow(custodian, key, "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt")
	}
	return g
}

func TestConformance(t *testing.T) {
	g := fake(t)
	file := g.ServiceAccountFile(custodian)
	token := g.Token(custodian)
	at := map[string]func(t *testing.T, url, ca string) kms.Provider{
		"the KMS misbehaves": func(t *testing.T, url, ca string) kms.Provider {
			return newAt(t, g.Ring, url, ca, "", token)
		},
		"the token endpoint misbehaves": func(t *testing.T, url, ca string) kms.Provider {
			raw, _ := os.ReadFile(file)
			moved := cloudfake.File(t, "moved.json", strings.ReplaceAll(string(raw), g.URL, url))
			return newAt(t, g.Ring, url, ca, moved, "")
		},
		"the metadata server misbehaves": func(t *testing.T, url, ca string) kms.Provider {
			p := newAt(t, g.Ring, url, ca, "", "")
			p.identity.metadata = url
			p.login.Login = p.identity.token
			return p
		},
	}
	for name, at := range at {
		t.Run(name, func(t *testing.T) {
			kmstest.Run(t, kmstest.Fixture{
				Provider: newAt(t, g.Ring, g.URL, g.CAFile, file, ""), Key: "one", OtherKey: "two", ChecksAAD: true,
				Denied:   newAt(t, g.Ring, g.URL, g.CAFile, g.ServiceAccountFile(denied), ""),
				RollOver: func(*testing.T) { g.Rotate("one") },
				At:       at, Secrets: g.Secrets(),
			})
		})
	}
}

// Every way of being someone, each to the one token endpoint it is for.
func TestIdentities(t *testing.T) {
	g := fake(t)
	const pool = "principal://iam.googleapis.com/projects/1234567890123/locations/global/workloadIdentityPools/my-pool/subject/vault"
	for _, who := range []string{cloudfake.GoogleAttached, pool} {
		g.Allow(who, "one", "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt")
	}
	g.Allow(pool, custodian, "iam.serviceAccounts.getAccessToken")
	subject, subjectJSON := g.Federate(pool, ""), g.Federate(pool, "id_token")
	for name, c := range map[string]struct {
		file, token string
		want        []string
	}{
		"a supplied token":                     {token: g.Token(custodian)},
		"a service account's key":              {file: g.ServiceAccountFile(custodian), want: []string{"POST /token"}},
		"the attached service account":         {want: []string{"GET /computeMetadata/v1/instance/service-accounts/default/token"}},
		"federation":                           {file: g.FederationFile(subject, "", ""), want: []string{"POST /v1/token"}},
		"federation, from JSON":                {file: g.FederationFile(subjectJSON, "id_token", ""), want: []string{"POST /v1/token"}},
		"federation, taking on an account too": {file: g.FederationFile(subject, "", custodian), want: []string{"POST /v1/token", "POST /v1/projects/-/serviceAccounts/" + custodian + ":generateAccessToken"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newAt(t, g.Ring, g.URL, g.CAFile, c.file, c.token)
			p.identity.metadata = g.URL
			p.login.Login = p.identity.token
			g.Requests()
			dk, err := p.Create(t.Context(), "one", "x")
			if err != nil {
				t.Fatal(err)
			}
			if got, _, err := p.Open(t.Context(), "one", dk.Sealed, "x"); err != nil || !bytes.Equal(got, dk.Key) {
				t.Fatal(err)
			}
			// One login serves both.
			want := append(c.want, "POST /v1/"+g.Ring+"/cryptoKeys/one:encrypt", "POST /v1/"+g.Ring+"/cryptoKeys/one:decrypt")
			if got := g.Requests(); !slices.Equal(got, want) {
				t.Errorf("asked %q\nwant  %q", got, want)
			}
		})
	}
}

// A token that ran out before its time is renewed, once: one that is refused
// when it is new is an answer.
func TestAnExpiredTokenIsRenewed(t *testing.T) {
	g := fake(t)
	p := newAt(t, g.Ring, g.URL, g.CAFile, g.ServiceAccountFile(custodian), "")
	dk, err := p.Create(t.Context(), "one", "x")
	if err != nil {
		t.Fatal(err)
	}
	g.Expire()
	if _, _, err := p.Open(t.Context(), "one", dk.Sealed, "x"); err != nil {
		t.Errorf("after the token ran out: %v", err)
	}
	stale := newAt(t, g.Ring, g.URL, g.CAFile, "", "a-token-nobody-gave")
	g.Requests()
	_, _, err = stale.Open(t.Context(), "one", dk.Sealed, "x")
	if err == nil || errors.Is(err, kms.ErrUnavailable) || strings.Contains(err.Error(), "a-token-nobody-gave") {
		t.Errorf("err = %v, want a refusal", err)
	}
	if n := len(g.Requests()); n != 1 {
		t.Errorf("%d requests with a new token that is refused, want 1", n)
	}
}

// https://docs.cloud.google.com/kms/docs/data-integrity-guidelines: discard what does
// not match, and ask again.
func TestDamageOnTheWayIsFoundAndTriedAgain(t *testing.T) {
	g := fake(t)
	p := newAt(t, g.Ring, g.URL, g.CAFile, "", g.Token(custodian))
	dk, err := p.Create(t.Context(), "one", "x")
	if err != nil {
		t.Fatal(err)
	}
	for _, damage := range []string{"plaintext", "aad", "ciphertext", "request", "opened"} {
		g.Damage = damage
		if damage == "opened" {
			var got []byte
			got, _, err = p.Open(t.Context(), "one", dk.Sealed, "x")
			if got != nil {
				t.Error("a damaged data key was given out")
			}
		} else {
			var got kms.DataKey
			got, err = p.Create(t.Context(), "one", "x")
			if got.Key != nil {
				t.Errorf("%s: a data key was given out", damage)
			}
		}
		if !errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("%s: err = %v, want one that is tried again", damage, err)
		}
	}
	g.Damage = "request"
	if _, _, err = p.Open(t.Context(), "one", dk.Sealed, "x"); !errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("a request damaged on the way: %v", err)
	}
}

func TestAnAnswerFromAnotherKeyIsRefused(t *testing.T) {
	g := fake(t)
	kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
		return newAt(t, g.Ring, url, ca, "", "tok")
	}}, "gcp:AAAA", []kmstest.Answer{{Name: "encrypted with two", Status: 200,
		Body: `{"name":"` + g.Ring + `/cryptoKeys/two/cryptoKeyVersions/1","ciphertext":"AAAA","ciphertextCrc32c":"1","verifiedPlaintextCrc32c":true,"verifiedAdditionalAuthenticatedDataCrc32c":true}`}})
}

// The form is https://docs.cloud.google.com/apis/design/errors#http_mapping, and
// which may be tried again https://google.aip.dev/194 with
// https://docs.cloud.google.com/kms/quotas
func TestDocumentedErrors(t *testing.T) {
	g := fake(t)
	e := func(name string, status int, code string, again bool) kmstest.Answer {
		body, _ := json.Marshal(map[string]any{"error": map[string]any{"code": status, "status": code, "message": "words"}})
		return kmstest.Answer{Name: name, Status: status, Body: string(body), Again: again}
	}
	kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
		return newAt(t, g.Ring, url, ca, "", "tok")
	}}, "gcp:AAAA", []kmstest.Answer{
		e("invalid", 400, "INVALID_ARGUMENT", false),
		e("a version that is not enabled", 400, "FAILED_PRECONDITION", false),
		e("no login", 401, "UNAUTHENTICATED", false),
		e("denied", 403, "PERMISSION_DENIED", false),
		e("not found", 404, "NOT_FOUND", false),
		e("over quota", 429, "RESOURCE_EXHAUSTED", true),
		e("internal", 500, "INTERNAL", true),
		e("unavailable", 503, "UNAVAILABLE", true),
		e("deadline", 504, "DEADLINE_EXCEEDED", true),
	})
}

func TestKeyStates(t *testing.T) {
	g := fake(t)
	k := g.AddKey("three")
	g.Allow(custodian, "three", "cloudkms.cryptoKeyVersions.useToEncrypt", "cloudkms.cryptoKeyVersions.useToDecrypt", "cloudkms.cryptoKeys.get")
	p := newAt(t, g.Ring, g.URL, g.CAFile, "", g.Token(custodian))
	dk, err := p.Create(t.Context(), "three", "x")
	if err != nil {
		t.Fatal(err)
	}
	if got := append(p.Warnings(t.Context(), "three"), p.Warnings(t.Context(), "one")...); len(got) != 0 { // "one" may not be read
		t.Errorf("warnings about a sound key, or one that may not be read: %q", got)
	}
	for _, c := range []struct {
		change func()
		opens  bool
		want   string
	}{
		{func() { k.State[0] = "DISABLED" }, false, "DISABLED"},
		{func() { k.State[0] = "DESTROY_SCHEDULED" }, false, "scheduled for destruction at 2014-11-01T15:01:23Z"},
		{func() { k.State[0] = "DESTROYED" }, false, "DESTROYED"},
		{func() { k.State[0], k.Primary = "ENABLED", 0 }, true, "no primary version"},
		{func() { k.Primary, k.Protection = 1, "SOFTWARE" }, true, "not by an HSM"},
		{func() { k.Protection, k.Algorithm = "HSM", "AES_128_GCM" }, true, "AES_128_GCM"},
		{func() { k.Purpose = "ASYMMETRIC_DECRYPT" }, false, "ASYMMETRIC_DECRYPT"},
	} {
		c.change()
		if got := p.Warnings(t.Context(), "three"); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("warnings %q, want one about %q", got, c.want)
		}
		_, _, err := p.Open(t.Context(), "three", dk.Sealed, "x")
		if (err == nil) != c.opens || errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("%s: err = %v; want it to open: %v, and a refusal otherwise", c.want, err, c.opens)
		}
	}
}

// Two providers in one process, made from two environments, stay two.
func TestSettingsAreReadOnce(t *testing.T) {
	a, b := fake(t), fake(t)
	pa := newAt(t, a.Ring, a.URL, a.CAFile, a.ServiceAccountFile(custodian), "")
	pb := newAt(t, b.Ring, b.URL, b.CAFile, b.ServiceAccountFile(custodian), "")
	kmstest.ClearEnv(t)
	t.Setenv("HOME", t.TempDir())
	for p, g := range map[*Provider]*cloudfake.Google{pa: a, pb: b} {
		a.Requests()
		b.Requests()
		if _, err := p.Create(context.Background(), "one", "x"); err != nil {
			t.Fatal(err)
		}
		if n, all := len(g.Requests()), len(a.Requests())+len(b.Requests()); n != 2 || all != 0 {
			t.Errorf("%d requests to its own KMS and %d to the other", n, all)
		}
	}
}

func TestSettings(t *testing.T) {
	kmstest.ClearEnv(t)
	const ring = "projects/p/locations/global/keyRings/r"
	federation := func(sts, iam string) string {
		return cloudfake.File(t, "federation.json", `{"type":"external_account","audience":"a","subject_token_type":"urn:ietf:params:oauth:token-type:jwt",
			"token_url":"`+sts+`","service_account_impersonation_url":"`+iam+`","credential_source":{"file":"/x"}}`)
	}
	g := cloudfake.NewGoogle(t)
	key := g.ServiceAccountFile(custodian)
	edited := func(old, new string) string {
		raw, _ := os.ReadFile(key)
		if !strings.Contains(string(raw), old) {
			t.Fatalf("no %s to change", old)
		}
		return cloudfake.File(t, "f.json", strings.Replace(string(raw), old, new, 1))
	}
	loose := edited("my-project", "my-project")
	if err := os.Chmod(loose, 0o644); err != nil { // #nosec G302 -- what is refused
		t.Fatal(err)
	}
	for _, c := range []struct{ name, value, want string }{
		{"GOOGLE_KMS_KEY_RING", "", "has to be projects/"},
		{"GOOGLE_KMS_KEY_RING", ring + "/cryptoKeys/k", "has to be projects/"},
		{"GOOGLE_KMS_KEY_RING", "projects/1234567890123/locations/global/keyRings/r", "by the id"},
		{"GOOGLE_KMS_ENDPOINT", "https://cloudkms.googleapis.com/v1", "without a path"},
		{"GOOGLE_KMS_KEY_RING", "projects/p/locations/../keyRings/r", "has to be projects/"},
		{"GOOGLE_KMS_ENDPOINT", "http://cloudkms.googleapis.com", "https"},
		{"GOOGLE_KMS_ENDPOINT", "https://cloudkms.googleapis.com.evil.example", "not an endpoint of Cloud KMS"},
		{"GOOGLE_KMS_ENDPOINT", "https://bucket.storage.googleapis.com", "not an endpoint of Cloud KMS"},
		{"GOOGLE_KMS_ENDPOINT", "https://storage-x.p.googleapis.com", "not an endpoint of Cloud KMS"},
		{"GOOGLE_KMS_ENDPOINT", "https://cloudkms.evilgoogleapis.com", "not an endpoint of Cloud KMS"},
		{"GOOGLE_KMS_ENDPOINT", "http://127.0.0.1:8080", "ARTIO_ALLOW_LOOPBACK_HTTP"},
		{"GOOGLE_APPLICATION_CREDENTIALS", "/no/such/file", "no such file"},
		{"GOOGLE_APPLICATION_CREDENTIALS", loose, "mode 0644"},
		{"GOOGLE_APPLICATION_CREDENTIALS", edited(g.URL+"/token", "https://tokens.example/token"), "not Google's token endpoint"},
		{"GOOGLE_APPLICATION_CREDENTIALS", edited(g.URL+"/token", "https://storage.googleapis.com/token"), "not Google's token endpoint"},
		{"GOOGLE_APPLICATION_CREDENTIALS", edited("service_account", "authorized_user"), "authorized_user"},
		{"GOOGLE_APPLICATION_CREDENTIALS", edited(`"googleapis.com"`, `"other.example"`), "universe"},
		{"GOOGLE_APPLICATION_CREDENTIALS", edited("PRIVATE KEY", "NOTHING"), "no usable private key"},
		{"GOOGLE_APPLICATION_CREDENTIALS", cloudfake.File(t, "aws.json", `{"type":"external_account","audience":"a","subject_token_type":"b",
			"token_url":"https://sts.googleapis.com/v1/token","credential_source":{"environment_id":"aws1","url":"http://169.254.169.254/x"}}`), "only a file is taken"},
		{"GOOGLE_APPLICATION_CREDENTIALS", cloudfake.File(t, "exec.json", `{"type":"external_account","audience":"a","subject_token_type":"b",
			"token_url":"https://sts.example/v1/token","credential_source":{"file":"/x"}}`), "a JWT is taken"},
		{"GOOGLE_APPLICATION_CREDENTIALS", federation("https://sts.example/v1/token", ""), "not the Security Token Service"},
		{"GOOGLE_APPLICATION_CREDENTIALS", federation("https://oauth2.googleapis.com/token", ""), "not the Security Token Service"},
		{"GOOGLE_APPLICATION_CREDENTIALS", federation("https://sts.googleapis.com/v1/token", "https://iam.example/v1/x"), "not the IAM Credentials API"},
		{"GOOGLE_KMS_ENDPOINT", "https://127.0.0.1:8080", "for tests"},
	} {
		t.Setenv("GOOGLE_KMS_KEY_RING", ring)
		t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // for the credential files, which name g
		if c.name == "GOOGLE_KMS_ENDPOINT" {
			t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "")
		}
		t.Setenv(c.name, c.value)
		if _, err := New(kmstest.Secrets(nil)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s=%q: err = %v, want %q", c.name, c.value, err, c.want)
		}
		t.Setenv(c.name, "")
	}
	for _, good := range []string{"https://cloudkms.europe-west3.rep.googleapis.com", "https://cloudkms-vault.p.googleapis.com"} {
		t.Setenv("GOOGLE_KMS_KEY_RING", ring)
		t.Setenv("GOOGLE_KMS_ENDPOINT", good)
		if _, err := New(kmstest.Secrets(nil)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

// A token endpoint that sends the request back does not put the credential in
// an error.
func TestALoginThatIsRefusedTellsNothing(t *testing.T) {
	g := fake(t)
	var sent []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		s := r.PostForm.Get("assertion") + r.PostForm.Get("subject_token")
		sent = append(sent, s)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": s})
	}))
	defer srv.Close()
	ca := cloudfake.File(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	for _, file := range []string{g.ServiceAccountFile(custodian), g.FederationFile(g.Federate("x", ""), "", "")} {
		raw, _ := os.ReadFile(file)
		p := newAt(t, g.Ring, srv.URL, ca, cloudfake.File(t, "f.json", strings.ReplaceAll(string(raw), g.URL, srv.URL)), "")
		_, err := p.Create(t.Context(), "one", "x")
		if s := sent[len(sent)-1]; err == nil || len(s) < 20 || strings.Contains(err.Error(), s[:20]) {
			t.Errorf("err = %v", err)
		}
	}
}

// A project is named by its id here, and an answer may have its number. Anything else
// that differs is another key.
func TestAProjectByIDOrNumber(t *testing.T) {
	for _, c := range []struct {
		project, answers string
		right            bool
	}{
		{"my-project", "", true}, {"my-project", "1234567890123", true}, {"my-project", "other-project", false},
	} {
		g := fake(t)
		g.Ring = "projects/" + c.project + "/locations/europe-west3/keyRings/keyring"
		g.AnswersWith = c.answers
		p := newAt(t, g.Ring, g.URL, g.CAFile, "", g.Token(custodian))
		dk, err := p.Create(t.Context(), "one", "x")
		if (err == nil) != c.right || errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("asked with %s, answered with %q: err = %v", c.project, c.answers, err)
		}
		if err == nil {
			if _, _, err := p.Open(t.Context(), "one", dk.Sealed, "x"); err != nil {
				t.Error(err)
			}
		}
	}
	p := &Provider{ring: "projects/p/locations/l/keyRings/r"}
	for _, bad := range []string{"", "projects//locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "projects/p/locations/m/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"projects/p/locations/l/keyRings/s/cryptoKeys/k/cryptoKeyVersions/1", "projects/p/locations/l/keyRings/r/cryptoKeys/j/cryptoKeyVersions/1",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/", "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1/x",
		"projects/p/locations/l/keyRings/r/cryptoKeys/k"} {
		if p.isVersionOf(bad, "k") {
			t.Errorf("%q is taken for a version of k", bad)
		}
	}
}

// Each part that tells one place from another is in what an approver reads.
func TestWhere(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range [][2]string{
		{"projects/p/locations/l/keyRings/r", ""}, {"projects/q/locations/l/keyRings/r", ""}, {"projects/p/locations/m/keyRings/r", ""},
		{"projects/p/locations/l/keyRings/s", ""}, {"projects/p/locations/l/keyRings/r", "https://cloudkms.europe-west3.rep.googleapis.com"},
	} {
		kmstest.ClearEnv(t)
		p := newAt(t, c[0], c[1], "", "", "tok")
		w, err := p.Where("k")
		if err != nil || seen[w.Address] || !strings.HasSuffix(w.Address, "/v1/"+c[0]) {
			t.Errorf("%v: %+v, %v", c, w, err)
		}
		seen[w.Address] = true
		if _, err := p.Where("k/cryptoKeyVersions/1"); err == nil {
			t.Error("a version is a key")
		}
	}
	// One place, however it is written.
	for _, same := range []string{"https://cloudkms.googleapis.com", "https://CloudKMS.googleapis.com:443/", " https://cloudkms.googleapis.com/ "} {
		w, err := newAt(t, "projects/p/locations/l/keyRings/r", same, "", "", "tok").Where("k")
		if err != nil || w.Address != "https://cloudkms.googleapis.com/v1/projects/p/locations/l/keyRings/r" {
			t.Errorf("%q: %+v, %v", same, w, err)
		}
	}
}

// What is sent to the token service is a token. A credential configuration that names
// any other file has it read and not sent.
func TestAFileThatHoldsNoTokenIsNotSent(t *testing.T) {
	g := fake(t)
	for _, content := range []string{"another-services-secret-id\n", "a.b", "a.b.c", "", "-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n"} {
		p := newAt(t, g.Ring, g.URL, g.CAFile, g.FederationFile(cloudfake.File(t, "other", content), "", ""), "")
		g.Requests()
		_, err := p.Create(t.Context(), "one", "x")
		if err == nil || errors.Is(err, kms.ErrUnavailable) || !strings.Contains(err.Error(), "no signed token") || content != "" && strings.Contains(err.Error(), content) {
			t.Errorf("%q: err = %v", content, err)
		}
		if got := g.Requests(); len(got) != 0 {
			t.Errorf("%q: asked %q", content, got)
		}
	}
}
