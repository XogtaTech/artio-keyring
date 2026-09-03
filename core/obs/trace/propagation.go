package trace

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
)

// Traceparent is the W3C header name.
const Traceparent = "traceparent"

// Format renders a span context as a traceparent value.
func Format(sc SpanContext) string {
	flags := "00"
	if sc.Sampled {
		flags = "01"
	}
	return "00-" + sc.TraceID.String() + "-" + sc.SpanID.String() + "-" + flags
}

// Parse reads a traceparent value. It accepts any version, as the spec asks,
// reading only the fields version 00 defines.
func Parse(v string) (SpanContext, bool) {
	v = strings.TrimSpace(v)
	parts := strings.Split(v, "-")
	if len(parts) < 4 || len(parts[0]) != 2 || parts[0] == "ff" {
		return SpanContext{}, false
	}
	if parts[0] == "00" && len(parts) != 4 {
		return SpanContext{}, false
	}
	var sc SpanContext
	if len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return SpanContext{}, false
	}
	if _, err := hex.Decode(sc.TraceID[:], []byte(parts[1])); err != nil {
		return SpanContext{}, false
	}
	if _, err := hex.Decode(sc.SpanID[:], []byte(parts[2])); err != nil {
		return SpanContext{}, false
	}
	flags, err := hex.DecodeString(parts[3])
	if err != nil {
		return SpanContext{}, false
	}
	sc.Sampled = flags[0]&1 == 1
	if !sc.Valid() {
		return SpanContext{}, false
	}
	return sc, true
}

// Inject writes the current span context into outbound headers.
func Inject(ctx context.Context, h http.Header) {
	sc := ContextOf(ctx)
	if sc.Valid() {
		h.Set(Traceparent, Format(sc))
	}
}

// Extract reads an inbound span context from headers.
func Extract(h http.Header) (SpanContext, bool) {
	return Parse(h.Get(Traceparent))
}
