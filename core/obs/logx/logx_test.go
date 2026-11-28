package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/xogtatech/artio-keyring/core/obs/trace"
	"github.com/xogtatech/artio-keyring/core/reqid"
)

func TestLinesAreJSONWithServiceAndCorrelationIds(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, Options{Service: "vaultsvc", Attrs: []slog.Attr{slog.String("version", "1.2")}})
	ctx := reqid.WithContext(context.Background(), "0123456789abcdef0123456789abcdef")
	ctx, span := (*trace.Provider)(nil).Start(ctx, "op", trace.KindInternal)
	defer span.End()
	log.With("component", "store").InfoContext(ctx, "stored", "count", 3)

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("not JSON: %s", buf.String())
	}
	for k, want := range map[string]any{
		"service":    "vaultsvc",
		"version":    "1.2",
		"component":  "store",
		"msg":        "stored",
		"count":      float64(3),
		"request_id": "0123456789abcdef0123456789abcdef",
		"trace_id":   span.Context().TraceID.String(),
		"span_id":    span.Context().SpanID.String(),
		"level":      "INFO",
	} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v (line %s)", k, line[k], want, buf.String())
		}
	}
}

func TestNoIdsMeansNoIdFields(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, Options{}).Info("plain")
	var line map[string]any
	json.Unmarshal(buf.Bytes(), &line)
	for _, k := range []string{"request_id", "trace_id", "span_id", "service"} {
		if _, has := line[k]; has {
			t.Errorf("%s present on a line with no context: %s", k, buf.String())
		}
	}
}

func TestLevelAndFormatFromStrings(t *testing.T) {
	if ParseLevel("WARN") != slog.LevelWarn || ParseLevel("") != slog.LevelInfo || ParseLevel("debug") != slog.LevelDebug {
		t.Fatal("level parsing")
	}
	if ParseFormat("text") != Text || ParseFormat("") != JSON || ParseFormat("JSON") != JSON {
		t.Fatal("format parsing")
	}
	var buf bytes.Buffer
	New(&buf, Options{Format: Text, Level: slog.LevelWarn}).Info("hidden")
	if buf.Len() != 0 {
		t.Fatal("info logged at warn level")
	}
	New(&buf, Options{Format: Text}).Warn("shown")
	if bytes.HasPrefix(buf.Bytes(), []byte("{")) {
		t.Fatalf("text format produced JSON: %s", buf.String())
	}
}
