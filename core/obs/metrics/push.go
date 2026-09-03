package metrics

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Push sends the registry to a Prometheus Pushgateway.
//
// A single-run tool has no port for Prometheus to scrape and is gone before
// the next scrape interval anyway. The Pushgateway is Prometheus's own answer
// to that: the run pushes its final metrics under a job name, the gateway
// holds them, and Prometheus scrapes the gateway. Grouping labels keep runs
// of different pipelines apart; without them a second pipeline's push would
// replace the first's.
//
// The request is a PUT, which replaces every metric in the group. A POST
// would merge, and a run that stopped reporting a metric would then leave
// the old value standing forever.
func (r *Registry) Push(ctx context.Context, gateway, job string, grouping map[string]string) error {
	if gateway == "" {
		return fmt.Errorf("metrics: no pushgateway address")
	}
	if job == "" {
		return fmt.Errorf("metrics: no job name")
	}
	u := strings.TrimRight(gateway, "/") + "/metrics/job/" + url.PathEscape(job)
	keys := make([]string, 0, len(grouping))
	for k := range grouping {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !labelRE.MatchString(k) {
			return fmt.Errorf("metrics: invalid grouping label %q", k)
		}
		v := grouping[k]
		if v == "" || strings.ContainsAny(v, "/%") {
			// The gateway's escape hatch for values its path syntax cannot
			// carry: base64 (URL alphabet, padded), with "=" alone for empty.
			enc := base64.URLEncoding.EncodeToString([]byte(v))
			if v == "" {
				enc = "="
			}
			u += "/" + k + "@base64/" + enc
			continue
		}
		u += "/" + k + "/" + url.PathEscape(v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, strings.NewReader(r.String()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ContentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("metrics: push to %s: %w", gateway, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("metrics: pushgateway returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// WriteFile writes the registry in text format for the node exporter's
// textfile collector, atomically, so a scrape never sees half a file.
func (r *Registry) WriteFile(path string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := r.WriteTo(f); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
