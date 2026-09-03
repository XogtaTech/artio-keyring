package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// OTLP exports spans to an OTLP/HTTP endpoint as JSON.
//
// JSON rather than protobuf so that no generated code is needed. The
// collector accepts both on the same port; the only difference is the
// Content-Type. The encoding follows the OTLP specification's JSON mapping,
// whose two surprises are that ids are hex strings rather than base64 and
// that 64-bit integers are strings.
type OTLP struct {
	// URL is the full traces endpoint, e.g. http://collector:4318/v1/traces.
	URL string
	// Headers are sent with every export, for endpoints that authenticate.
	Headers map[string]string
	// Client defaults to one with a 10s timeout.
	Client *http.Client
}

// Export sends one batch.
func (o *OTLP) Export(ctx context.Context, spans []*Span) error {
	if len(spans) == 0 {
		return nil
	}
	body, err := json.Marshal(encode(spans))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	c := o.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("trace: export to %s: %w", o.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("trace: collector returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// FromEnv builds a provider from the standard OTEL_* variables:
//
//	OTEL_EXPORTER_OTLP_TRACES_ENDPOINT  full traces URL, or
//	OTEL_EXPORTER_OTLP_ENDPOINT         base URL, to which /v1/traces is added
//	OTEL_EXPORTER_OTLP_HEADERS          k=v,k=v
//	OTEL_SERVICE_NAME                   overrides the service argument
//	OTEL_SDK_DISABLED                   "true" disables tracing entirely
//
// With no endpoint set the provider is a no-op, and the error is
// ErrNoEndpoint so a caller can log that tracing is off without treating it
// as a failure.
func FromEnv(service string, opts ...Option) (*Provider, error) {
	if n := os.Getenv("OTEL_SERVICE_NAME"); n != "" {
		service = n
	}
	if strings.EqualFold(os.Getenv("OTEL_SDK_DISABLED"), "true") {
		return New(service, nil, opts...), ErrNoEndpoint
	}
	u := os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
	if u == "" {
		if base := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); base != "" {
			u = strings.TrimRight(base, "/") + "/v1/traces"
		}
	}
	if u == "" {
		return New(service, nil, opts...), ErrNoEndpoint
	}
	exp := &OTLP{URL: u, Headers: map[string]string{}}
	for _, kv := range strings.Split(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS"), ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			exp.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return New(service, exp, opts...), nil
}

// The OTLP JSON shapes. Only the fields a span needs.

type otlpRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKV `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID      string     `json:"traceId"`
	SpanID       string     `json:"spanId"`
	ParentSpanID string     `json:"parentSpanId,omitempty"`
	Name         string     `json:"name"`
	Kind         int        `json:"kind"`
	Start        string     `json:"startTimeUnixNano"`
	End          string     `json:"endTimeUnixNano"`
	Attributes   []otlpKV   `json:"attributes"`
	Status       otlpStatus `json:"status"`
}

type otlpStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type otlpKV struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpValue struct {
	String *string  `json:"stringValue,omitempty"`
	Bool   *bool    `json:"boolValue,omitempty"`
	Int    *string  `json:"intValue,omitempty"`
	Double *float64 `json:"doubleValue,omitempty"`
}

func value(v any) otlpValue {
	switch x := v.(type) {
	case string:
		return otlpValue{String: &x}
	case bool:
		return otlpValue{Bool: &x}
	case int:
		s := strconv.FormatInt(int64(x), 10)
		return otlpValue{Int: &s}
	case int64:
		s := strconv.FormatInt(x, 10)
		return otlpValue{Int: &s}
	case uint64:
		s := strconv.FormatUint(x, 10)
		return otlpValue{Int: &s}
	case float64:
		return otlpValue{Double: &x}
	case time.Duration:
		s := strconv.FormatInt(x.Nanoseconds(), 10)
		return otlpValue{Int: &s}
	case error:
		s := x.Error()
		return otlpValue{String: &s}
	}
	s := fmt.Sprint(v)
	return otlpValue{String: &s}
}

func kvs(attrs []Attr) []otlpKV {
	out := make([]otlpKV, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, otlpKV{Key: a.Key, Value: value(a.Value)})
	}
	return out
}

func encode(spans []*Span) otlpRequest {
	// Every span in a batch came from one provider, so one resource block.
	p := spans[0].p
	res := []otlpKV{{Key: "service.name", Value: value(p.service)}}
	res = append(res, kvs(p.resource)...)
	out := make([]otlpSpan, 0, len(spans))
	for _, s := range spans {
		s.mu.Lock()
		o := otlpSpan{
			TraceID:    s.sc.TraceID.String(),
			SpanID:     s.sc.SpanID.String(),
			Name:       s.name,
			Kind:       int(s.kind),
			Start:      strconv.FormatInt(s.start.UnixNano(), 10),
			End:        strconv.FormatInt(s.end.UnixNano(), 10),
			Attributes: kvs(s.attrs),
			Status:     otlpStatus{Code: int(s.status), Message: s.msg},
		}
		if !s.parent.IsZero() {
			o.ParentSpanID = s.parent.String()
		}
		s.mu.Unlock()
		out = append(out, o)
	}
	return otlpRequest{ResourceSpans: []otlpResourceSpans{{
		Resource:   otlpResource{Attributes: res},
		ScopeSpans: []otlpScopeSpans{{Scope: otlpScope{Name: "snook-obs/trace"}, Spans: out}},
	}}}
}
