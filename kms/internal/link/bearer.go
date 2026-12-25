package link

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
)

// Bearer holds the access token of a cloud's identity service, and logs in
// again when it has run out.
type Bearer struct {
	// Login fetches a token and says how long it lasts.
	Login func(ctx context.Context) (token string, lasts time.Duration, err error)

	token string
	until time.Time
}

// Forget drops the token. The cloud keeps nothing to give back.
func (b *Bearer) Forget() { b.token = "" }

// Send makes one request with the token. body is nil for a GET. A 401 for a
// token held from an earlier request may be one that ran out early (a clock
// that is wrong, a revocation), so that is answered with one new login. A 401
// for a token just given is the KMS's answer. sent is what may not be in an
// error made of the answer.
func (b *Bearer) Send(ctx context.Context, c *http.Client, method, to string, header http.Header, body []byte) (raw []byte, resp *http.Response, sent []byte, err error) {
	for {
		held := b.token != "" && time.Now().Before(b.until)
		if !held {
			token, lasts, err := b.Login(ctx)
			if err != nil {
				return nil, nil, nil, err
			}
			b.token, b.until = token, time.Now().Add(lasts-lasts/10)
		}
		req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
		if err != nil {
			return nil, nil, nil, err
		}
		for k, v := range header {
			req.Header[k] = v
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		sent = []byte(b.token)
		req.Header.Set("Authorization", "Bearer "+b.token)
		raw, resp, err = Send(c, req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			return raw, resp, sent, err
		}
		b.Forget()
		if !held {
			return raw, resp, sent, nil
		}
		clear(raw)
	}
}

// Token reads the token out of an identity service's answer: OAuth 2.0's
// access_token and expires_in, which some send as text, or expires_on, the time
// itself, which Azure App Service sends instead.
func Token(raw []byte) (token string, lasts time.Duration, err error) {
	var t struct {
		AccessToken string      `json:"access_token"`
		ExpiresIn   json.Number `json:"expires_in"`
		ExpiresOn   json.Number `json:"expires_on"`
	}
	if json.Unmarshal(raw, &t) != nil || t.AccessToken == "" {
		return "", 0, errors.New("the identity service's answer holds no access token")
	}
	if s, err := strconv.ParseInt(t.ExpiresIn.String(), 10, 32); err == nil {
		lasts = time.Duration(s) * time.Second
	} else if on, err := strconv.ParseInt(t.ExpiresOn.String(), 10, 64); err == nil {
		lasts = time.Until(time.Unix(on, 0))
	}
	return t.AccessToken, max(lasts, 0), nil // one of unknown life is used once
}

// CheckCloudURL holds an address that a token or a credential goes to to the
// cloud's own hosts: https, and a name that is one of domains or ends in a
// ".domain" of them. A loopback address is accepted by the rule for Artio's own
// links, for tests and a local forwarder.
func CheckCloudURL(name, raw string, domains ...string) error {
	if err := secrets.CheckArtioEndpoint(name, raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New(name + " is not a URL")
	}
	host := strings.ToLower(u.Hostname())
	for _, d := range domains {
		if host == strings.TrimPrefix(d, ".") && d[0] != '.' || strings.HasSuffix(host, "."+strings.TrimPrefix(d, ".")) {
			return nil
		}
	}
	if Loopback(host) {
		return nil
	}
	return errors.New(name + " is " + host + ", which is not a host of this cloud (" + strings.Join(domains, ", ") + ")")
}
