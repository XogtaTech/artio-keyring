package kmstest

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xogtatech/artio-keyring/kms"
)

// Answer is one answer that a KMS documents, and what it means.
type Answer struct {
	Name   string
	Status int
	Body   string
	// Again is whether the vendor says that the same request may be made again,
	// so that the using side does.
	Again bool
}

// Answers checks how a provider reads its KMS's documented errors: a request
// that may succeed later is ErrUnavailable, and everything else is final. A
// provider whose credential is not asked for at its KMS's address gets this
// answer from the KMS alone.
func Answers(t *testing.T, f Fixture, sealed string, answers []Answer) {
	for _, a := range answers {
		t.Run(a.Name, func(t *testing.T) {
			srv, ca := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(a.Status)
				_, _ = io.Copy(w, strings.NewReader(a.Body))
			})
			p := f.At(t, srv.URL, ca)
			_, err := p.Create(context.Background(), f.Key, aad)
			_, _, err2 := p.Open(context.Background(), f.Key, sealed, aad)
			for _, err := range []error{err, err2} {
				if err == nil {
					t.Fatal("it was taken for an answer")
				}
				if errors.Is(err, kms.ErrUnavailable) != a.Again {
					t.Errorf("err = %v; to be tried again: want %v", err, a.Again)
				}
			}
		})
	}
}

// serve starts a server and writes its certificate to a file.
func serve(t *testing.T, h http.HandlerFunc) (srv *httptest.Server, caFile string) {
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // a cloud on this machine is for tests alone
	srv = httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, caFile
}
