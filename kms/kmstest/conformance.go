package kmstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
)

// Fixture is a provider and what it is tested against.
type Fixture struct {
	// Provider is one whose identity may create and open data keys under Key
	// and OtherKey.
	Provider      kms.Provider
	Key, OtherKey string

	// ChecksAAD is whether the KMS authenticates additional data.
	ChecksAAD bool

	// Denied, when set, is a provider whose identity the KMS knows and which may
	// neither create nor open under Key.
	Denied kms.Provider

	// RollOver, when set, makes a new version of Key.
	RollOver func(t *testing.T)

	// At returns the provider pointed at another server, whose certificate caFile
	// signs, or no provider's CA when caFile is "". It is how the suite plays a KMS
	// that misbehaves, which no real one does on request.
	At func(t *testing.T, url, caFile string) kms.Provider

	// Secrets are the credentials the providers hold. None may be in an error.
	Secrets []string
}

const aad, otherAAD = "conformance one", "conformance two"

// Run is the conformance suite.
func Run(t *testing.T, f Fixture) {
	ctx := context.Background()
	safe := func(t *testing.T, err error, also ...[]byte) {
		t.Helper()
		if err == nil {
			return
		}
		for _, s := range f.Secrets {
			also = append(also, []byte(s))
		}
		for _, s := range also {
			for _, form := range []string{string(s), base64.StdEncoding.EncodeToString(s), base64.RawURLEncoding.EncodeToString(s)} {
				if len(s) > 0 && strings.Contains(err.Error(), form) {
					t.Errorf("an error holds a secret (%d bytes long)", len(s))
				}
			}
		}
	}
	create := func(t *testing.T) kms.DataKey {
		t.Helper()
		dk, err := f.Provider.Create(ctx, f.Key, aad)
		if err != nil {
			t.Fatal(err)
		}
		return dk
	}
	refused := func(t *testing.T, p kms.Provider, key, sealed, aad string, secret ...[]byte) {
		t.Helper()
		got, _, err := p.Open(ctx, key, sealed, aad)
		if err == nil || got != nil {
			t.Error("opened")
		} else if errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("a refusal is reported as the KMS not answering: %v", err)
		}
		safe(t, err, secret...)
	}

	t.Run("round trip", func(t *testing.T) {
		a, b := create(t), create(t)
		if len(a.Key) != kms.DataKeyBytes || bytes.Equal(a.Key, make([]byte, kms.DataKeyBytes)) || bytes.Equal(a.Key, b.Key) {
			t.Fatal("not two fresh data keys")
		}
		if a.Sealed == "" || strings.ContainsAny(a.Sealed, ", \t\r\n") || bytes.Contains([]byte(a.Sealed), a.Key) {
			t.Errorf("unusable sealed form")
		}
		got, _, err := f.Provider.Open(ctx, f.Key, a.Sealed, aad)
		if err != nil || !bytes.Equal(got, a.Key) {
			t.Fatalf("open: %v", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		dk := create(t)
		// A KMS whose sealing is not authenticated may open to something else;
		// it may not open to the data key.
		got, _, err := f.Provider.Open(ctx, f.OtherKey, dk.Sealed, aad)
		if bytes.Equal(got, dk.Key) {
			t.Error("opened under another key")
		}
		if errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("a refusal is reported as the KMS not answering: %v", err)
		}
		safe(t, err, dk.Key)
		for _, bad := range []string{"", "../sys/x", "a?b=c", "a b"} {
			if _, err := f.Provider.Create(ctx, bad, aad); err == nil {
				t.Errorf("created under the key %q", bad)
			}
		}
	})
	t.Run("damaged", func(t *testing.T) {
		dk := create(t)
		for _, bad := range []string{"", "x", dk.Sealed[:len(dk.Sealed)/2]} {
			got, _, err := f.Provider.Open(ctx, f.Key, bad, aad)
			if bytes.Equal(got, dk.Key) || err == nil && len(got) != kms.DataKeyBytes {
				t.Error("opened a damaged data key")
			}
			safe(t, err, dk.Key)
		}
	})
	t.Run("one spelling", func(t *testing.T) {
		// The end of each part, in every character: base64 has bits there that most
		// decoders pass over. And line breaks, which they pass over as well.
		dk := create(t)
		n := 0
		for _, other := range Spellings(dk.Sealed) {
			if got, _, err := f.Provider.Open(ctx, f.Key, other, aad); err == nil && bytes.Equal(got, dk.Key) {
				t.Errorf("opened spelled with a change at the end of a part or with a line break (%d characters, %d)", len(dk.Sealed), n)
			}
			n++
		}
	})
	t.Run("wrong context", func(t *testing.T) {
		if !f.ChecksAAD {
			t.Skip("this KMS takes no additional data")
		}
		dk := create(t)
		refused(t, f.Provider, f.Key, dk.Sealed, otherAAD, dk.Key)
	})
	t.Run("denied identity", func(t *testing.T) {
		if f.Denied == nil {
			t.Skip("no denied identity here")
		}
		dk := create(t)
		refused(t, f.Denied, f.Key, dk.Sealed, aad, dk.Key)
		if _, err := f.Denied.Create(ctx, f.Key, aad); err == nil {
			t.Error("created")
		} else if errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("a refusal is reported as the KMS not answering: %v", err)
		}
	})
	t.Run("an old key version after a roll-over", func(t *testing.T) {
		if f.RollOver == nil {
			t.Skip("no roll-over here")
		}
		old := create(t)
		f.RollOver(t)
		got, _, err := f.Provider.Open(ctx, f.Key, old.Sealed, aad)
		if err != nil || !bytes.Equal(got, old.Key) {
			t.Errorf("a data key from before the roll-over: %v", err)
		}
		if dk := create(t); dk.Sealed == old.Sealed {
			t.Error("the same data key again")
		}
	})
	t.Run("closed and used again", func(t *testing.T) {
		if err := f.Provider.Close(ctx); err != nil {
			t.Fatal(err)
		}
		create(t)
	})

	// both makes both requests of p and hands each error to check.
	both := func(t *testing.T, p kms.Provider, ctx context.Context, check func(error)) {
		t.Helper()
		sealed := create(t)
		defer clear(sealed.Key)
		dk, err := p.Create(ctx, f.Key, aad)
		if err == nil || dk.Key != nil || dk.Sealed != "" {
			t.Error("created a data key")
		}
		safe(t, err)
		check(err)
		got, _, err := p.Open(ctx, f.Key, sealed.Sealed, aad)
		if err == nil || got != nil {
			t.Error("opened a data key")
		}
		safe(t, err, sealed.Key)
		check(err)
	}
	unavailable := func(t *testing.T) func(error) {
		return func(err error) {
			if !errors.Is(err, kms.ErrUnavailable) {
				t.Errorf("err = %v, want ErrUnavailable", err)
			}
		}
	}
	final := func(t *testing.T) func(error) {
		return func(err error) {
			if errors.Is(err, kms.ErrUnavailable) {
				t.Errorf("err = %v, want a refusal", err)
			}
		}
	}
	t.Run("unreachable", func(t *testing.T) {
		srv, ca := serve(t, nil)
		url := srv.URL
		srv.Close()
		both(t, f.At(t, url, ca), ctx, unavailable(t))
	})
	t.Run("slow", func(t *testing.T) {
		done := make(chan struct{})
		defer close(done)
		srv, ca := serve(t, func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-done:
			case <-r.Context().Done():
			}
		})
		p := f.At(t, srv.URL, ca)
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		both(t, p, short, unavailable(t))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %s to give up", d)
		}
	})
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv, ca := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
			both(t, f.At(t, srv.URL, ca), ctx, unavailable(t))
		})
	}
	// Every answer that is wrong and not an outage.
	for name, h := range map[string]http.HandlerFunc{
		"refused, repeating the request": func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var said strings.Builder
			_ = r.Header.Write(&said)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.Copy(w, strings.NewReader(echo(said.String()+string(body))))
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.Copy(w, strings.NewReader(`{"pad":"`+strings.Repeat("x", 2<<20)+`"}`))
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.Copy(w, strings.NewReader("<html>sign in</html>"))
		},
		"empty":      func(http.ResponseWriter, *http.Request) {},
		"no fields":  func(w http.ResponseWriter, _ *http.Request) { _, _ = io.Copy(w, strings.NewReader(`{}`)) },
		"wrong type": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.Copy(w, strings.NewReader(`[{"data":7}]`)) },
	} {
		t.Run(name, func(t *testing.T) {
			srv, ca := serve(t, h)
			both(t, f.At(t, srv.URL, ca), ctx, final(t))
		})
	}
	t.Run("creating refused, repeating the data key", func(t *testing.T) {
		// A provider that makes the data key itself sends it to be encrypted.
		var sent []string
		srv, ca := serve(t, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			for _, m := range dataKeyRE.FindAllStringSubmatch(string(body), -1) {
				sent = append(sent, m[1])
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.Copy(w, strings.NewReader(echo(strings.Join(sent, " "))))
		})
		_, err := f.At(t, srv.URL, ca).Create(ctx, f.Key, aad)
		for _, s := range sent {
			if err == nil || strings.Contains(err.Error(), s[:20]) {
				t.Error("an error holds the data key")
			}
		}
	})
	t.Run("a certificate that does not verify", func(t *testing.T) {
		asked := false
		srv, _ := serve(t, func(http.ResponseWriter, *http.Request) { asked = true })
		both(t, f.At(t, srv.URL, ""), ctx, final(t))
		if asked {
			t.Error("a request was sent to it")
		}
	})
	t.Run("a server without TLS 1.3", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(nil)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} // #nosec G402 -- what the suite checks is refused
		srv.StartTLS()
		t.Cleanup(srv.Close)
		both(t, f.At(t, srv.URL, ""), ctx, func(err error) {
			if errors.Is(err, kms.ErrUnavailable) || err != nil && !strings.Contains(err.Error(), "ARTIO_TLS_MIN") {
				t.Errorf("err = %v, want a refusal that says what to do", err)
			}
		})
	})
	t.Run("a redirect elsewhere", func(t *testing.T) {
		asked := false
		elsewhere, _ := serve(t, func(http.ResponseWriter, *http.Request) { asked = true })
		srv, ca := serve(t, http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect).ServeHTTP)
		both(t, f.At(t, srv.URL, ca), ctx, final(t))
		if asked {
			t.Error("it was followed")
		}
	})
}

// Spellings are s with the last character of each of its parts, which . : and = end,
// replaced by every other one of base64, and with a line break put in or after it. None
// is s, and nothing that takes s may take one of them for it.
func Spellings(s string) []string {
	var out []string
	for i := range len(s) {
		if strings.ContainsRune(".:=", rune(s[i])) || i+1 < len(s) && !strings.ContainsRune(".:=", rune(s[i+1])) {
			continue
		}
		for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_" {
			if byte(c) != s[i] { // #nosec G115 -- ASCII
				out = append(out, s[:i]+string(c)+s[i+1:])
			}
		}
		out = append(out, s[:i]+"\n"+s[i:], s[:i+1]+"\r"+s[i+1:])
	}
	return out
}

// dataKeyRE is 32 bytes in JSON, in either alphabet of base64.
var dataKeyRE = regexp.MustCompile(`"([A-Za-z0-9+/_-]{43})=?"`)

// echo puts text where each KMS's error message goes.
func echo(said string) string {
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", " ", "\n", " ").Replace(said)
	return `{"error":{"code":"Forbidden","status":"PERMISSION_DENIED","message":"` + q + `"},"error_description":"` + q + `","errors":["` + q + `"],"__type":"AccessDeniedException","message":"` + q + `","RemoteException":{"message":"` + q + `","exception":"AccessControlException"}}`
}

// ClearEnv keeps the developer's own KMS settings out of a test.
func ClearEnv(t *testing.T) {
	t.Helper()
	for _, e := range os.Environ() {
		n, _, _ := strings.Cut(e, "=")
		for _, p := range []string{"VAULT_", "AWS_", "RANGER_KMS_", "GOOGLE_", "AZURE_", "IDENTITY_"} {
			if strings.HasPrefix(n, p) {
				t.Setenv(n, "")
			}
		}
	}
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "")
	t.Setenv("ARTIO_TLS_MIN", "")
}

// Secrets are kms.Settings for a test: the environment, with these credentials.
type Secrets map[string]string

// Get implements kms.Settings.
func (Secrets) Get(name string) string { return os.Getenv(name) }

// Secret implements kms.Settings.
func (s Secrets) Secret(name string) (string, error) { return s[name], nil }
