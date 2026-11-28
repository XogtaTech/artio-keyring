package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

// A local throughput run through the handler in process: N subjects with one
// value each, posted in batches on W goroutines; first pass mints, the next
// two resolve. ARTIO_KEYRING_LOAD=1 enables it; ARTIO_KEYRING_LOAD_ROWS (200000),
// ARTIO_KEYRING_LOAD_BATCH (5000), ARTIO_KEYRING_LOAD_WORKERS (8). Not a correctness test.
func TestLoadEncrypt(t *testing.T) {
	if os.Getenv("ARTIO_KEYRING_LOAD") == "" {
		t.Skip("set ARTIO_KEYRING_LOAD=1")
	}
	n, _ := strconv.Atoi(os.Getenv("ARTIO_KEYRING_LOAD_ROWS"))
	if n == 0 {
		n = 200000
	}
	bs, _ := strconv.Atoi(os.Getenv("ARTIO_KEYRING_LOAD_BATCH"))
	if bs == 0 {
		bs = 5000
	}
	workers, _ := strconv.Atoi(os.Getenv("ARTIO_KEYRING_LOAD_WORKERS"))
	if workers == 0 {
		workers = 8
	}
	_, store := testServiceWithStore(t)
	h := Routes(Options{Store: store, RestrictedCapability: "test-cap", APIToken: "test-token",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	subjects := make([]string, n)
	values := make([]string, n)
	for i := range subjects {
		subjects[i] = "load:" + strconv.Itoa(i)
		values[i] = "value number " + strconv.Itoa(i) + " of the load"
	}
	post := func(lo, hi int) {
		body, _ := json.Marshal(map[string]any{"dataset": "load", "subjects": subjects[lo:hi], "values": values[lo:hi]})
		r := httptest.NewRequest("POST", "/v1/encrypt", bytes.NewReader(body))
		r.Header.Set("authorization", "test-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("status %d: %s", w.Code, w.Body.String())
		}
	}
	run := func(label string) {
		start := time.Now()
		var wg sync.WaitGroup
		next := make(chan int, workers)
		for g := 0; g < workers; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for lo := range next {
					post(lo, min(lo+bs, n))
				}
			}()
		}
		for lo := 0; lo < n; lo += bs {
			next <- lo
		}
		close(next)
		wg.Wait()
		d := time.Since(start)
		fmt.Printf("%s: %d values in %v = %.0f values/s (batch %d, workers %d, gomaxprocs %d)\n",
			label, n, d.Round(time.Millisecond), float64(n)/d.Seconds(), bs, workers, runtime.GOMAXPROCS(0))
	}
	run("mint")
	run("resolve")
	run("resolve")
}
