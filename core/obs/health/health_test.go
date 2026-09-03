package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLiveChecksNothing(t *testing.T) {
	rec := httptest.NewRecorder()
	Live().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/live", nil))
	if rec.Code != 200 || rec.Body.String() != "{\"status\":\"alive\"}\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestReadyReportsEveryComponentAndNamesTheFailingOnes(t *testing.T) {
	c := New()
	c.Add("database", func(context.Context) error { return nil })
	c.Add("keyring", func(context.Context) error { return errors.New("connection refused") })
	c.Add("catalog", func(context.Context) error { return nil })

	rec := httptest.NewRecorder()
	c.Ready().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
	var rep Report
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Ready || len(rep.NotReadyBecause) != 1 || rep.NotReadyBecause[0] != "keyring" {
		t.Fatalf("report %+v", rep)
	}
	if !rep.Components["database"].OK || rep.Components["keyring"].OK || rep.Components["keyring"].Error != "connection refused" {
		t.Fatalf("components %+v", rep.Components)
	}

	c.Add("keyring", func(context.Context) error { return nil })
	rec = httptest.NewRecorder()
	c.Ready().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != 200 {
		t.Fatalf("after fix: %d %s", rec.Code, rec.Body.String())
	}
}

func TestReadyBoundsASlowCheck(t *testing.T) {
	c := New()
	c.Timeout = 30 * time.Millisecond
	c.Add("slow", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	})
	start := time.Now()
	rep := c.Run(context.Background())
	if time.Since(start) > time.Second {
		t.Fatal("readiness waited for the slow check")
	}
	if rep.Ready || rep.Components["slow"].Error != context.DeadlineExceeded.Error() {
		t.Fatalf("report %+v", rep)
	}
}

func TestReadyWithNoChecksIsReady(t *testing.T) {
	rep := New().Run(context.Background())
	if !rep.Ready || len(rep.Components) != 0 {
		t.Fatalf("%+v", rep)
	}
}
