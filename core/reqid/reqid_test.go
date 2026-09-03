package reqid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewIsHexOfTheDeclaredWidth(t *testing.T) {
	a, b := New(), New()
	if len(a) != Len*2 || !isValid(a) {
		t.Fatalf("id %q", a)
	}
	if a == b {
		t.Fatal("two ids collided")
	}
}

func TestInboundIdIsKeptOnlyWhenWellFormed(t *testing.T) {
	good := strings.Repeat("ab", Len)
	for _, tc := range []struct {
		in   string
		kept bool
	}{
		{good, true},
		{strings.ToUpper(good), false},
		{good[:len(good)-1], false},
		{good + "0", false},
		{"", false},
		{"deadbeef\ninjected line", false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set(Header, tc.in)
		got := FromRequest(r)
		if (got == tc.in) != tc.kept {
			t.Errorf("%q: got %q, kept=%v", tc.in, got, tc.kept)
		}
		if !isValid(got) {
			t.Errorf("%q: replacement %q is not valid", tc.in, got)
		}
	}
}

func TestMiddlewareAttachesAndEchoes(t *testing.T) {
	var seen string
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = FromContext(r.Context())
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if seen == "" || rec.Header().Get(Header) != seen {
		t.Fatalf("seen %q, echoed %q", seen, rec.Header().Get(Header))
	}
}

func TestContextRoundTripAndOutboundStamp(t *testing.T) {
	ctx := WithContext(context.Background(), "x")
	if FromContext(ctx) != "x" || FromContext(context.Background()) != "" {
		t.Fatal("context round trip")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	SetHeader(r, "")
	if r.Header.Get(Header) != "" {
		t.Fatal("empty id was stamped")
	}
	SetHeader(r, "y")
	if r.Header.Get(Header) != "y" {
		t.Fatal("id not stamped")
	}
}
