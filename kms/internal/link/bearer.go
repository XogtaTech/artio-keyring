package link

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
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

// CheckCloudURL holds an address that a token or a credential goes to to the hosts of
// the cloud that hosts names, whole and in lower case, over https. A loopback address
// is for tests, over https or not, and only under the flag that lets Artio's own links
// be plain http there.
func CheckCloudURL(name, raw string, hosts *regexp.Regexp, what string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New(name + " is not a URL")
	}
	host := strings.ToLower(u.Hostname())
	if Loopback(host) {
		if flag := strings.TrimSpace(os.Getenv(secrets.AllowLoopbackHTTPEnv)); flag != "1" && !strings.EqualFold(flag, "true") {
			return errors.New(name + " is " + host + ", which is this machine and not " + what + "; for tests, set " + secrets.AllowLoopbackHTTPEnv + "=1")
		}
		return secrets.CheckArtioEndpoint(name, raw)
	}
	if err := secrets.CheckArtioEndpoint(name, raw); err != nil {
		return err
	}
	if !hosts.MatchString(host) {
		return errors.New(name + " is " + host + ", which is not " + what)
	}
	return nil
}

// CheckAgent holds the address of a platform's credential agent, which a process is
// told by its environment, to this machine: a loopback address, or one of those that at
// takes. What is sent there is a credential.
func CheckAgent(name, raw string, at func(ip net.IP) bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
		return errors.New(name + " is not a URL")
	}
	if Loopback(u.Hostname()) {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && at(ip) {
		return nil
	}
	return errors.New(name + " is not on this machine, where the platform's credential agent is")
}

// JWT returns the token in b, a file that a platform or an identity provider writes. A
// file of anything else is refused, and not sent to whoever a token is sent to.
func JWT(b []byte) (string, error) {
	s := strings.TrimSpace(string(b))
	f := strings.Split(s, ".")
	for _, part := range f {
		if raw, err := base64.RawURLEncoding.DecodeString(part); len(f) != 3 || err != nil || len(raw) == 0 {
			return "", errors.New("the file holds no signed token (JWT)")
		}
	}
	var header struct {
		Alg string `json:"alg"`
	}
	raw, _ := base64.RawURLEncoding.DecodeString(f[0])
	if json.Unmarshal(raw, &header) != nil || header.Alg == "" {
		return "", errors.New("the file holds no signed token (JWT)")
	}
	return s, nil
}
