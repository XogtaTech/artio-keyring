package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

func limitedServer(slots int, wait time.Duration) *server {
	return &server{
		token: testToken, m: newVaultMetrics(metrics.NewRegistry()),
		slots: make(chan struct{}, slots), queueWait: wait,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// The overload shape from 25 Sep: far more callers than the service can
// serve at once, each holding its slot for a while. Every caller must get an
// answer — served, or refused with a retryable 503 — and none may hang.
func TestOverloadIsRefusedNotHung(t *testing.T) {
	const slots, callers = 2, 12
	s := limitedServer(slots, 50*time.Millisecond)
	release := make(chan struct{})
	var inFlight, peak int
	var mu sync.Mutex
	h := s.limited(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		<-release
		mu.Lock()
		inFlight--
		mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	})

	codes := make(chan int, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h(rec, httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil))
			if rec.Code == http.StatusServiceUnavailable && rec.Header().Get("retry-after") == "" {
				t.Error("a 503 without retry-after is not retryable to the client")
			}
			codes <- rec.Code
		}()
	}
	// Give the queue time to time out, then let the slot holders finish.
	time.Sleep(200 * time.Millisecond)
	close(release)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callers still waiting after 5s: overload hung instead of refusing")
	}
	close(codes)
	served, refused := 0, 0
	for c := range codes {
		switch c {
		case http.StatusTeapot:
			served++
		case http.StatusServiceUnavailable:
			refused++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if served != slots || refused != callers-slots {
		t.Errorf("served %d, refused %d; want %d and %d", served, refused, slots, callers-slots)
	}
	if peak > slots {
		t.Errorf("%d requests in flight at once, limit %d", peak, slots)
	}
}

// Under a limit, a burst queues and is served in turn when the wait allows it.
func TestBurstQueuesAndCompletes(t *testing.T) {
	const slots, callers = 3, 40
	s := limitedServer(slots, 5*time.Second)
	var mu sync.Mutex
	inFlight, peak := 0, 0
	h := s.limited(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h(rec, httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil))
			if rec.Code != http.StatusTeapot {
				t.Errorf("status %d, want every queued caller served", rec.Code)
			}
		}()
	}
	wg.Wait()
	if peak > slots {
		t.Errorf("%d in flight at once, limit %d", peak, slots)
	}
}

func TestNoLimitConfiguredPassesThrough(t *testing.T) {
	s := configured()
	rec := httptest.NewRecorder()
	s.limited(ok)(rec, httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestCallerLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newCallerLimiter(10, 20)
	l.now = func() time.Time { return now }

	if ok, _ := l.allow("a", 20); !ok {
		t.Fatal("a full bucket refused its burst")
	}
	ok, wait := l.allow("a", 5)
	if ok || wait != 500*time.Millisecond {
		t.Fatalf("empty bucket: ok=%v wait=%v, want refused for 500ms", ok, wait)
	}
	if ok, _ := l.allow("b", 20); !ok {
		t.Fatal("one caller's spending limited another's")
	}
	now = now.Add(time.Second)
	if ok, _ := l.allow("a", 10); !ok {
		t.Fatal("a second's refill at 10/s did not admit 10")
	}
	if ok, wait := l.allow("a", 21); ok || wait != 0 {
		t.Fatalf("a request over the burst: ok=%v wait=%v, want a flat refusal", ok, wait)
	}
}

func TestCallerLimiterForgetsIdleCallersPastTheCap(t *testing.T) {
	now := time.Unix(0, 0)
	l := newCallerLimiter(1, 1)
	l.now = func() time.Time { return now }
	for i := 0; i < maxCallers; i++ {
		l.allow(fmt.Sprint(i), 1)
	}
	now = now.Add(time.Hour)
	l.allow("new", 1)
	if len(l.buckets) != 1 {
		t.Fatalf("%d buckets after a sweep, want only the new caller", len(l.buckets))
	}
}

func TestCallerOf(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/encrypt", nil)
	r.RemoteAddr = "caller.example:4431"
	if got := callerOf(r); got != "addr:caller.example" {
		t.Fatalf("callerOf = %q", got)
	}
}

// Deterministic encryption switched off: refused before the store is asked,
// and only for the equality-preserving mode.
func TestDeterministicCanBeDisabled(t *testing.T) {
	h := Routes(Options{APIToken: testToken, DisableDeterministic: true,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: metrics.NewRegistry()})
	code, body := callRaw(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a"],"values":["x"],"determinism":"subject"}`, "")
	if code != http.StatusForbidden || !strings.Contains(body, "disabled") {
		t.Fatalf("deterministic with it disabled: %d %s", code, body)
	}
}

func TestDeterministicRateIsPerCaller(t *testing.T) {
	h := Routes(Options{APIToken: testToken, DeterministicRate: 1, DeterministicBurst: 2,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: metrics.NewRegistry()})
	body := `{"dataset":"d","subjects":["a","b","c"],"values":["x","y","z"],"determinism":"subject"}`
	code, msg := callRaw(t, h, "POST", "/v1/encrypt", body, "")
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("3 values against a burst of 2: %d %s, want 413", code, msg)
	}
}

// The limit and the disable switch act on deterministic requests and nothing
// else; with a store this runs end to end, and the random mode is untouched.
func TestDeterministicControlsLeaveRandomModeAlone(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.DisableDeterministic = true
		o.DeterministicRate, o.DeterministicBurst = 1, 1
	})
	code, body := call(t, h, "POST", "/v1/encrypt",
		`{"dataset":"d","subjects":["a","b"],"values":["x","y"]}`, "")
	if code != http.StatusOK {
		t.Fatalf("random-mode encrypt: %d %v", code, body)
	}
}

func TestDeterministicRateRefusesThenRecovers(t *testing.T) {
	h, _ := testServiceSized(t, 0, func(o *Options) {
		o.DeterministicRate, o.DeterministicBurst = 10, 2
	})
	body := `{"dataset":"d","subjects":["a","b"],"values":["x","y"],"determinism":"subject"}`
	if code, out := call(t, h, "POST", "/v1/encrypt", body, ""); code != http.StatusOK {
		t.Fatalf("first: %d %v", code, out)
	}
	code, _ := call(t, h, "POST", "/v1/encrypt", body, "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("second, immediately: %d, want 429", code)
	}
	time.Sleep(300 * time.Millisecond) // 2 values at 10/s
	if code, out := call(t, h, "POST", "/v1/encrypt", body, ""); code != http.StatusOK {
		t.Fatalf("after refill: %d %v", code, out)
	}
}

// The deadlock condition end to end: many more concurrent minting callers
// than pool connections (64 against 4, where the old code hung past 2),
// through the real handlers and store, with the in-flight limit set below the
// pool as artio-keyringd sets it. Every caller is served.
func TestManyMintingCallersSmallPoolThroughTheAPI(t *testing.T) {
	const conns, callers = 4, 64
	h, _ := testServiceSized(t, conns, func(o *Options) { o.MaxInFlight = conns - 1 })
	var wg sync.WaitGroup
	errs := make(chan string, callers)
	done := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, out := call(t, h, "POST", "/v1/encrypt", fmt.Sprintf(
				`{"dataset":"d","subjects":["s:%d:a","s:%d:b"],"values":["x","y"]}`, i, i), "")
			if code != http.StatusOK {
				errs <- fmt.Sprintf("caller %d: %d %v", i, code, out)
			}
		}(i)
	}
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatalf("%d callers on %d connections did not finish in 60s", callers, conns)
	}
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
