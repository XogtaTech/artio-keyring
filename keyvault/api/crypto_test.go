package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

func callRaw(t *testing.T, h http.Handler, method, path, body, cap string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	r.Header.Set("authorization", testToken)
	if cap != "" {
		r.Header.Set("x-restricted-capability", cap)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func strs(t *testing.T, body map[string]any, key string) []string {
	t.Helper()
	raw, _ := body[key].([]any)
	out := make([]string, len(raw))
	for i, v := range raw {
		out[i], _ = v.(string)
	}
	return out
}

// The data goes to the key. A value sealed by the vault opens again through the
// vault, and the caller never holds a key in either direction.
func TestEncryptAndDecryptRoundTripThroughTheVault(t *testing.T) {
	h := testService(t)
	code, body := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["cust:1","cust:2","cust:1"],
		  "values":["SMITH","JONES","SMITH"]}`, "")
	if code != 200 {
		t.Fatalf("encrypt: %d %v", code, body)
	}
	sealed := strs(t, body, "values")
	if len(sealed) != 3 {
		t.Fatalf("values = %v, want three", sealed)
	}
	for i, v := range sealed {
		if !strings.HasPrefix(v, "enc:") {
			t.Errorf("value %d is not enciphered: %q", i, v)
		}
		if v == "SMITH" || v == "JONES" {
			t.Errorf("value %d came back in the clear", i)
		}
	}

	payload, _ := json.Marshal(map[string]any{
		"subjects": []string{"cust:1", "cust:2", "cust:1"},
		"values":   sealed,
	})
	code, body = call(t, h, "POST", "/v1/decrypt", string(payload), "test-cap")
	if code != 200 {
		t.Fatalf("decrypt: %d %v", code, body)
	}
	if got := strs(t, body, "values"); got[0] != "SMITH" || got[1] != "JONES" || got[2] != "SMITH" {
		t.Errorf("round trip = %v, want [SMITH JONES SMITH]", got)
	}
}

// The property the whole design turns on: no response from either endpoint
// carries key material.
//
// Checked against the real DEK rather than by pattern. There is no longer an
// endpoint that would hand one over — which is the point — so the key comes
// from the store the handler is using, and the response bodies are searched for
// it.
func TestNoResponseCarriesKeyMaterial(t *testing.T) {
	h, store := testServiceWithStore(t)

	_, encBody := callRaw(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["cust:9"],"values":["SMITH"]}`, "")

	keys, err := store.Resolve(context.Background(), []string{"cust:9"}, nil)
	if err != nil {
		t.Fatalf("resolving the subject's key to test against: %v", err)
	}
	dek := base64.StdEncoding.EncodeToString(keys[0].DEK)
	raw := string(keys[0].DEK)
	pgstore.Zero(keys)

	if strings.Contains(encBody, dek) || strings.Contains(encBody, raw) {
		t.Error("the encrypt response carries the subject's key")
	}
	var parsed map[string]any
	_ = json.Unmarshal([]byte(encBody), &parsed)
	sealed := strs(t, parsed, "values")

	payload, _ := json.Marshal(map[string]any{
		"subjects": []string{"cust:9"}, "values": sealed,
	})
	_, decBody := callRaw(t, h, "POST", "/v1/decrypt", string(payload), "test-cap")
	if strings.Contains(decBody, dek) || strings.Contains(decBody, raw) {
		t.Error("the decrypt response carries the subject's key")
	}
}

// Reading protected values back is the privileged direction, gated the way
// Artio Custody gates detokenize.
func TestDecryptRequiresTheCapability(t *testing.T) {
	h := testService(t)
	code, _ := call(t, h, "POST", "/v1/decrypt",
		`{"subjects":["cust:1"],"values":["enc:x:y"]}`, "")
	if code != http.StatusForbidden {
		t.Errorf("decrypt without the capability = %d, want 403", code)
	}
}

// Decryption resolves and never mints: minting on a read path would
// manufacture the very thing an erasure destroyed.
func TestDecryptDoesNotMintForAnUnknownSubject(t *testing.T) {
	h := testService(t)
	code, body := call(t, h, "POST", "/v1/decrypt",
		`{"subjects":["never:seen"],"values":["enc:x:y"]}`, "test-cap")
	if code != http.StatusNotFound {
		t.Errorf("unknown subject = %d, want 404: %v", code, body)
	}
}

// Positional, so a mismatch is refused rather than silently truncated.
func TestCryptoEndpointsRefuseAMismatchedLength(t *testing.T) {
	h := testService(t)
	for _, path := range []string{"/v1/encrypt", "/v1/decrypt"} {
		code, _ := call(t, h, "POST", path,
			`{"dataset":"d","subjects":["a:1","b:2"],"values":["one"]}`, "test-cap")
		if code != http.StatusBadRequest {
			t.Errorf("%s with mismatched lengths = %d, want 400", path, code)
		}
	}
}
