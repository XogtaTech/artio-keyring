package link

import (
	"errors"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		url            string
		allow, err, pt bool
	}{
		{"https://keyring.internal:18090", false, false, false},
		{"http://keyring.internal:18090", false, true, false},
		{"http://keyring.internal:18090", true, true, false},
		{"http://10.1.2.3:18090", true, true, false},
		{"http://127.0.0.1:18090", false, true, false},
		{"http://127.0.0.1:18090", true, false, true},
		{"http://[::1]:18090", true, false, true},
		{"http://localhost:18090", true, false, true},
		{"http://localhost.example:18090", true, true, false},
		{"ftp://keyring:21", true, true, false},
		{"https://u:p@keyring:18090", false, true, false},
	} {
		pt, err := Check("ARTIO_KEYRING_ENDPOINT", c.url, c.allow)
		if (err != nil) != c.err || pt != c.pt {
			t.Errorf("%s allow=%v: plaintext %v err %v", c.url, c.allow, pt, err)
		}
	}
	if _, err := Check("x", "http://remote", true); !errors.Is(err, ErrPlaintext) {
		t.Fatalf("not ErrPlaintext: %v", err)
	}
}

func TestLoopbackHTTPAllowed(t *testing.T) {
	t.Setenv(AllowLoopbackHTTPEnv, "")
	if ok, _ := LoopbackHTTPAllowed(false); ok {
		t.Fatal("unset allowed")
	}
	t.Setenv(AllowLoopbackHTTPEnv, "1")
	if ok, err := LoopbackHTTPAllowed(false); !ok || err != nil {
		t.Fatalf("1: %v %v", ok, err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "sure")
	if _, err := LoopbackHTTPAllowed(false); err == nil {
		t.Fatal("non-boolean accepted")
	}
}
