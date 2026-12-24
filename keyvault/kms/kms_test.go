package kms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	vaultA = "11111111-2222-3333-4444-555555555555"
	vaultB = "66666666-7777-8888-9999-000000000000"
	keyOp  = "transit/keyring-operational"
	keyRes = "transit/keyring-restricted"
	arn    = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"
)

var (
	kek = []byte("0123456789abcdef0123456789abcdef")
	op1 = Binding{VaultID: vaultA, Kind: "operational", Version: 1}
)

// fakeKMS answers as Vault Transit and as AWS KMS do, one AES-GCM key per key
// name. The live tests are what check it against the real thing.
type fakeKMS struct {
	keys map[string]cipher.AEAD
	// ignoresAAD is a KMS that does not know the parameter: Vault before 1.9.
	ignoresAAD bool
	status     int // non-zero: refuse everything with it
	failures   int // answer this many requests with status, then serve; 0 is all of them
	requests   int
	last       *http.Request
	lastBody   []byte
}

func (f *fakeKMS) aead(key string) cipher.AEAD {
	if f.keys[key] == nil {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		block, _ := aes.NewCipher(raw)
		f.keys[key], _ = cipher.NewGCM(block)
	}
	return f.keys[key]
}

func (f *fakeKMS) seal(key string, plain, aad []byte) []byte {
	if f.ignoresAAD {
		aad = nil
	}
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	return f.aead(key).Seal(nonce, nonce, plain, aad)
}

func (f *fakeKMS) open(key string, ct, aad []byte) ([]byte, bool) {
	if f.ignoresAAD {
		aad = nil
	}
	if len(ct) < 12 {
		return nil, false
	}
	plain, err := f.aead(key).Open(nil, ct[:12], ct[12:], aad)
	return plain, err == nil
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.last = r
	f.lastBody, _ = io.ReadAll(r.Body)
	f.requests++
	if f.failures > 0 && f.requests > f.failures {
		f.status = 0
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = io.WriteString(w, `{"errors":["permission denied"],"__type":"AccessDeniedException","Message":"not allowed"}`)
		return
	}
	if r.URL.Path == "/" {
		f.aws(w, r)
		return
	}
	if r.URL.Path == "/v1/auth/token/revoke-self" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/v1/auth/approle/login" {
		_, _ = io.WriteString(w, `{"auth":{"client_token":"from-approle"}}`)
		return
	}
	var in struct {
		Plaintext  []byte `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
		AAD        []byte `json:"associated_data"`
	}
	_ = json.Unmarshal(f.lastBody, &in)
	part := strings.Split(r.URL.Path, "/") // "", v1, transit, op, name
	data := map[string]any{}
	if part[3] == "encrypt" {
		data["ciphertext"] = "vault:v1:" + base64.StdEncoding.EncodeToString(f.seal(part[4], in.Plaintext, in.AAD))
	} else {
		ct, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(in.Ciphertext, "vault:v1:"))
		plain, ok := f.open(part[4], ct, in.AAD)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errors":["cipher: message authentication failed"]}`)
			return
		}
		data["plaintext"] = plain
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"request_id": "req-1", "data": data})
}

func (f *fakeKMS) aws(w http.ResponseWriter, r *http.Request) {
	var in struct {
		KeyId                     string
		Plaintext, CiphertextBlob []byte
		EncryptionContext         map[string]string
	}
	_ = json.Unmarshal(f.lastBody, &in)
	aad, _ := json.Marshal(in.EncryptionContext) // sorted
	w.Header().Set("X-Amzn-Requestid", "aws-1")
	if r.Header.Get("X-Amz-Target") == "TrentService.Encrypt" {
		_ = json.NewEncoder(w).Encode(map[string]any{"CiphertextBlob": f.seal(in.KeyId, in.Plaintext, aad)})
		return
	}
	plain, ok := f.open(in.KeyId, in.CiphertextBlob, aad)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"InvalidCiphertextException"}`)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"Plaintext": plain})
}

// quickRetries keeps the number of tries and drops the waits.
func quickRetries(t *testing.T) {
	was := retryWaits
	retryWaits = make([]time.Duration, len(was))
	t.Cleanup(func() { retryWaits = was })
}

func noSecrets(string) (string, error) { return "", nil }

func only(name, value string) func(string) (string, error) {
	return func(n string) (string, error) {
		if n == name {
			return value, nil
		}
		return "", nil
	}
}

// clearEnv keeps the developer's own Vault and AWS settings out of a test.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, e := range os.Environ() {
		n, _, _ := strings.Cut(e, "=")
		if strings.HasPrefix(n, "VAULT_") || strings.HasPrefix(n, "AWS_") {
			t.Setenv(n, "")
		}
	}
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "")
}

// serve starts f over TLS and returns its address and CA file.
func serve(t *testing.T, h http.Handler) (addr, ca string, srv *httptest.Server) {
	t.Helper()
	clearEnv(t)
	srv = httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, ca, srv
}

type backend struct {
	Backend
	fake            *fakeKMS
	srv             *httptest.Server
	key, restricted string
}

// eachBackend runs a test against both backends.
func eachBackend(t *testing.T, test func(t *testing.T, b backend)) {
	t.Run(VaultTransit, func(t *testing.T) {
		f := &fakeKMS{keys: map[string]cipher.AEAD{}}
		addr, ca, srv := serve(t, f)
		t.Setenv("VAULT_ADDR", addr)
		t.Setenv("VAULT_CACERT", ca)
		k, err := New(VaultTransit, only("VAULT_TOKEN", "tok"))
		if err != nil {
			t.Fatal(err)
		}
		test(t, backend{k, f, srv, keyOp, keyRes})
	})
	t.Run(AWSKMS, func(t *testing.T) {
		f := &fakeKMS{keys: map[string]cipher.AEAD{}}
		addr, ca, srv := serve(t, f)
		t.Setenv("AWS_ENDPOINT_URL_KMS", addr)
		t.Setenv("AWS_CA_BUNDLE", ca)
		t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
		k, err := New(AWSKMS, only("AWS_SECRET_ACCESS_KEY", "not-a-real-secret"))
		if err != nil {
			t.Fatal(err)
		}
		test(t, backend{k, f, srv, arn, strings.Replace(arn, "key/1", "key/2", 1)})
	})
}

func wrapped(t *testing.T, k Backend, key string, b Binding) string {
	t.Helper()
	w, _, err := Wrap(context.Background(), k, key, b, kek)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// relabel gives a wrapped KEK the fields in the clear of another binding, as
// someone swapping two ciphertexts would.
func relabel(t *testing.T, w string, to Binding) string {
	t.Helper()
	f := strings.SplitN(w, ".", 5)
	if len(f) != 5 {
		t.Fatalf("wrapped form has %d fields", len(f))
	}
	return strings.Join([]string{Prefix, to.Kind, itoa(to.Version), to.VaultID, f[4]}, ".")
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestWrapAndUnwrap(t *testing.T) {
	eachBackend(t, func(t *testing.T, b backend) {
		w := wrapped(t, b, b.key, op1)
		// It goes on one line of a prior-KEK list, which splits on commas.
		if strings.ContainsAny(w, ", \n") || bytes.Contains([]byte(w), kek) {
			t.Fatalf("unusable wrapped form %q", w)
		}
		got, ref, err := Unwrap(context.Background(), b, b.key, op1, w)
		if err != nil || !bytes.Equal(got, kek) {
			t.Fatalf("unwrap: %v", err)
		}
		if ref == "" {
			t.Error("no request id to find this use in the KMS's log by")
		}
	})
}

// A ciphertext opens as what it was wrapped as and nothing else, even when the
// fields in the clear are rewritten to match.
func TestSwappedCiphertextsAreRefused(t *testing.T) {
	others := map[string]Binding{
		"another vault":   {VaultID: vaultB, Kind: "operational", Version: 1},
		"another kind":    {VaultID: vaultA, Kind: "restricted", Version: 1},
		"another version": {VaultID: vaultA, Kind: "operational", Version: 2},
	}
	for _, ignores := range []bool{false, true} {
		eachBackend(t, func(t *testing.T, b backend) {
			b.fake.ignoresAAD = ignores
			w := wrapped(t, b, b.key, op1)
			for what, as := range others {
				if _, _, err := Unwrap(context.Background(), b, b.key, as, w); !errors.Is(err, ErrBinding) {
					t.Errorf("%s: err = %v, want ErrBinding", what, err)
				}
				got, _, err := Unwrap(context.Background(), b, b.key, as, relabel(t, w, as))
				if err == nil || got != nil {
					t.Errorf("%s, relabelled (KMS ignores context: %v): opened", what, ignores)
				}
				// The KMS is the one to refuse. One that does not check the
				// context leaves it to the binding inside.
				if errors.Is(err, ErrBinding) != ignores {
					t.Errorf("%s (KMS ignores context: %v): err = %v", what, ignores, err)
				}
			}
		})
	}
}

func TestWrongKeyAndDamageAreRefused(t *testing.T) {
	eachBackend(t, func(t *testing.T, b backend) {
		w := wrapped(t, b, b.key, op1)
		if _, _, err := Unwrap(context.Background(), b, b.restricted, op1, w); err == nil {
			t.Error("opened under another KMS key")
		}
		mid := len(w) - 20
		damaged := w[:mid] + map[bool]string{true: "B", false: "A"}[w[mid] == 'A'] + w[mid+1:]
		if _, _, err := Unwrap(context.Background(), b, b.key, op1, damaged); err == nil {
			t.Error("opened a damaged ciphertext")
		}
	})
}

func TestARefusalAndAnOutageAreErrors(t *testing.T) {
	quickRetries(t)
	eachBackend(t, func(t *testing.T, b backend) {
		w := wrapped(t, b, b.key, op1)
		b.fake.status = http.StatusForbidden
		if got, _, err := Unwrap(context.Background(), b, b.key, op1, w); err == nil || got != nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("refused: err = %v, want the status", err)
		}
		b.srv.Close()
		if got, _, err := Unwrap(context.Background(), b, b.key, op1, w); err == nil || got != nil {
			t.Error("a KMS that is down gave a KEK")
		}
	})
}

func TestAKEKInTheClearIsRefusedAndNotEchoed(t *testing.T) {
	eachBackend(t, func(t *testing.T, b backend) {
		b.fake.last = nil
		const clearKEK = "000102030405060708090a0b0c0d0e0f"
		_, _, err := Unwrap(context.Background(), b, b.key, op1, clearKEK)
		if !errors.Is(err, ErrNotWrapped) || strings.Contains(err.Error(), clearKEK) {
			t.Errorf("err = %v", err)
		}
		if b.fake.last != nil {
			t.Error("it was sent to the KMS")
		}
	})
}

func TestBindingsAndKeysAreChecked(t *testing.T) {
	eachBackend(t, func(t *testing.T, b backend) {
		for _, bad := range []Binding{
			{VaultID: "", Kind: "operational", Version: 1},
			{VaultID: vaultA + " kind=restricted", Kind: "operational", Version: 1},
			{VaultID: vaultA, Kind: "other", Version: 1},
			{VaultID: vaultA, Kind: "operational", Version: 0},
		} {
			if _, _, err := Wrap(context.Background(), b, b.key, bad, kek); err == nil {
				t.Errorf("wrapped for %+v", bad)
			}
		}
		for _, bad := range []string{"", "keyring", "transit/../sys", "transit/a?b=c", "https://evil/x",
			strings.Replace(arn, "key/", "alias/", 1), strings.Replace(arn, "eu-west-1", "evil.example/", 1)} {
			if _, _, err := Wrap(context.Background(), b, bad, op1, kek); err == nil {
				t.Errorf("accepted the key %q", bad)
			}
		}
	})
}

func TestTheVaultLinkIsVerified(t *testing.T) {
	f := &fakeKMS{keys: map[string]cipher.AEAD{}}
	addr, ca, _ := serve(t, f)
	secret := only("VAULT_TOKEN", "tok")

	t.Setenv("VAULT_ADDR", addr) // its CA not named
	k, err := New(VaultTransit, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Wrap(context.Background(), k, keyOp, op1, kek); err == nil || f.last != nil {
		t.Errorf("sent a KEK to a server whose certificate does not verify: %v", err)
	}

	t.Setenv("VAULT_CACERT", ca)
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	if _, err := New(VaultTransit, secret); err == nil {
		t.Error("accepted VAULT_SKIP_VERIFY")
	}
	t.Setenv("VAULT_SKIP_VERIFY", "")
	for _, plain := range []string{"http://vault.example:8200", "http://127.0.0.1:8200", ""} {
		t.Setenv("VAULT_ADDR", plain)
		if _, err := New(VaultTransit, secret); err == nil {
			t.Errorf("accepted VAULT_ADDR=%q", plain)
		}
	}

	// A redirect must not carry the token or the KEK to another host.
	redirect, ca2, _ := serve(t, http.RedirectHandler(addr+"/v1/transit/encrypt/x", http.StatusTemporaryRedirect))
	t.Setenv("VAULT_ADDR", redirect)
	t.Setenv("VAULT_CACERT", ca2)
	if k, err = New(VaultTransit, secret); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Wrap(context.Background(), k, keyOp, op1, kek); err == nil || f.last != nil {
		t.Errorf("followed a redirect: %v", err)
	}
}

func TestVaultAppRoleLogin(t *testing.T) {
	f := &fakeKMS{keys: map[string]cipher.AEAD{}}
	addr, ca, _ := serve(t, f)
	t.Setenv("VAULT_ADDR", addr)
	t.Setenv("VAULT_CACERT", ca)
	if _, err := New(VaultTransit, noSecrets); err == nil {
		t.Error("started with no credential")
	}
	t.Setenv("VAULT_ROLE_ID", "role")
	k, err := New(VaultTransit, only("VAULT_SECRET_ID", "sid"))
	if err != nil {
		t.Fatal(err)
	}
	wrapped(t, k, keyOp, op1)
	if got := f.last.Header.Get("X-Vault-Token"); got != "from-approle" {
		t.Errorf("token = %q", got)
	}
	// The login is given back, and a token the operator supplied is not.
	if err := Release(context.Background(), k); err != nil || f.last.URL.Path != "/v1/auth/token/revoke-self" ||
		f.last.Header.Get("X-Vault-Token") != "from-approle" {
		t.Errorf("release: %v, last request %s", err, f.last.URL.Path)
	}
	wrapped(t, k, keyOp, op1) // logs in again
	theirs, err := New(VaultTransit, only("VAULT_TOKEN", "operators"))
	if err != nil {
		t.Fatal(err)
	}
	wrapped(t, theirs, keyOp, op1)
	before := f.requests
	if err := Release(context.Background(), theirs); err != nil || f.requests != before {
		t.Errorf("released a token the operator supplied: %v", err)
	}
}

// A KMS that blinks is asked again; one that refuses is not, and one that stays
// away is given up on.
func TestRetries(t *testing.T) {
	quickRetries(t)
	most := len(retryWaits) + 1
	for _, c := range []struct {
		name             string
		status, failures int
		tries            int
		opens            bool
	}{
		{"unavailable, then back", http.StatusServiceUnavailable, 2, 3, true},
		{"throttled, then not", http.StatusTooManyRequests, 1, 2, true},
		{"unavailable throughout", http.StatusBadGateway, 0, most, false},
		{"refused", http.StatusForbidden, 0, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachBackend(t, func(t *testing.T, b backend) {
				w := wrapped(t, b, b.key, op1)
				b.fake.requests, b.fake.status, b.fake.failures = 0, c.status, c.failures
				got, _, err := Unwrap(context.Background(), b, b.key, op1, w)
				if (err == nil) != c.opens || c.opens && !bytes.Equal(got, kek) {
					t.Errorf("err = %v", err)
				}
				if b.fake.requests != c.tries {
					t.Errorf("%d tries, want %d", b.fake.requests, c.tries)
				}
			})
		})
	}
	// The caller's deadline ends the waiting.
	retryWaits = []time.Duration{time.Hour}
	eachBackend(t, func(t *testing.T, b backend) {
		b.fake.status = http.StatusServiceUnavailable
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if _, _, err := Wrap(ctx, b, b.key, op1, kek); err == nil || ctx.Err() == nil {
			t.Errorf("err = %v before the deadline", err)
		}
	})
}

func TestWhatIsRetried(t *testing.T) {
	throttled := []byte(`{"__type":"ThrottlingException"}`)
	bad := &http.Response{StatusCode: http.StatusBadRequest}
	if !retryable(throttled, bad, nil) || retryable([]byte(`{"__type":"InvalidCiphertextException"}`), bad, nil) {
		t.Error("AWS throttles with a 400, and refuses with one")
	}
	if !retryable(nil, nil, io.ErrUnexpectedEOF) {
		t.Error("a broken connection is not retried")
	}
	if retryable(nil, nil, &tls.CertificateVerificationError{Err: errors.New("unknown authority")}) {
		t.Error("a certificate that does not verify is retried")
	}
}

// AWS's published example (its Signature Version 4 test suite, get-vanilla).
func TestSignV4KnownAnswer(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	creds := awsCreds{id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"} // #nosec G101 -- AWS's documented example credential
	signV4(req, nil, creds, "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestAWSContainerCredentials(t *testing.T) {
	f := &fakeKMS{keys: map[string]cipher.AEAD{}}
	addr, ca, _ := serve(t, f)
	t.Setenv("AWS_ENDPOINT_URL_KMS", addr)
	t.Setenv("AWS_CA_BUNDLE", ca)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "pod-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"AccessKeyId":"ROLEKEY","SecretAccessKey":"s","Token":"session"}`)
	}))
	defer agent.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", agent.URL)
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "pod-token")
	k, err := New(AWSKMS, noSecrets)
	if err != nil {
		t.Fatal(err)
	}
	wrapped(t, k, arn, op1)
	if got := f.last.Header.Get("Authorization"); !strings.Contains(got, "Credential=ROLEKEY/") || !strings.Contains(got, "x-amz-security-token") {
		t.Errorf("signed with %s", got)
	}
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://credentials.example/")
	if _, _, err := Wrap(context.Background(), k, arn, op1, kek); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Errorf("err = %v, want a refusal of a plain http credential endpoint elsewhere", err)
	}

	t.Setenv("AWS_ACCESS_KEY_ID", "half")
	if _, err := New(AWSKMS, noSecrets); err == nil {
		t.Error("accepted a key id with no secret")
	}
}
