package azurekv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	secrets "github.com/xogtatech/artio-ingest/artio-secrets"
	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/internal/link"
)

const metadataServer = "http://169.254.169.254"

// identity gets access tokens for resource.
type identity struct {
	client   *http.Client
	resource string
	supplied string

	tenant, clientID, secret, tokenFile, authority string

	endpoint, endpointHeader string // of App Service and what is built on it
	metadata                 string // of a virtual machine
}

// check refuses half a configuration, which would otherwise be another
// identity than the one meant.
func (id identity) check() error {
	switch {
	case id.supplied != "":
		return nil
	case id.secret != "" && id.tokenFile != "":
		return errors.New("AZURE_CLIENT_SECRET_FILE and AZURE_FEDERATED_TOKEN_FILE are one or the other")
	case (id.secret != "" || id.tokenFile != "") && (id.tenant == "" || id.clientID == ""):
		return errors.New("AZURE_TENANT_ID and AZURE_CLIENT_ID are required with AZURE_CLIENT_SECRET_FILE or AZURE_FEDERATED_TOKEN_FILE")
	case strings.Trim(id.tenant, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != "":
		return errors.New("AZURE_TENANT_ID is not a tenant's id or domain")
	case id.endpoint != "" && id.endpointHeader == "" && id.secret == "" && id.tokenFile == "":
		return errors.New("IDENTITY_ENDPOINT without IDENTITY_HEADER is an Azure Arc machine's, whose managed identity is not taken here: use AZURE_FEDERATED_TOKEN_FILE or AZURE_CLIENT_SECRET_FILE")
	}
	return nil
}

func (id identity) token(ctx context.Context) (string, time.Duration, error) {
	if id.supplied != "" {
		return id.supplied, time.Hour, nil
	}
	if id.secret != "" || id.tokenFile != "" {
		token, lasts, err := id.application(ctx)
		if err != nil {
			err = fmt.Errorf("logging in to Azure as the application %s: %w", id.clientID, err)
		}
		return token, lasts, err
	}
	token, lasts, err := id.managed(ctx)
	if err != nil {
		err = fmt.Errorf("logging in to Azure: no credential is configured, and there is no managed identity: %w", err)
	}
	return token, lasts, err
}

// application logs in to Microsoft Entra ID with the client credentials grant.
// The token file is read each time, because whoever writes it renews it.
func (id identity) application(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id.clientID}, "scope": {id.resource + "/.default"}}
	sent := []byte(id.secret)
	if id.secret != "" {
		form.Set("client_secret", id.secret)
	} else {
		jwt, err := os.ReadFile(id.tokenFile) // #nosec G304 G703 -- the operator's or the platform's AZURE_FEDERATED_TOKEN_FILE
		if err != nil {
			return "", 0, fmt.Errorf("the token of workload identity: %w", err)
		}
		if sent = bytes.TrimSpace(jwt); len(sent) == 0 {
			return "", 0, fmt.Errorf("the token of workload identity: %s is empty", id.tokenFile)
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", string(sent))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, id.authority+"/"+id.tenant+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return id.ask(req, sent, false)
}

// managed asks the platform for the managed identity's token.
func (id identity) managed(ctx context.Context) (string, time.Duration, error) {
	q := url.Values{"resource": {id.resource}}
	if id.clientID != "" {
		q.Set("client_id", id.clientID)
	}
	header, to := http.Header{}, id.metadata+"/metadata/identity/oauth2/token"
	if id.endpoint != "" {
		// Written by the platform, not by the operator. Plain http only where the
		// platform's agents live, on this host.
		u, err := url.Parse(id.endpoint)
		if err != nil || u.Scheme != "https" && !secrets.ProxyAlwaysDirect(u.Hostname()) {
			return "", 0, errors.New("IDENTITY_ENDPOINT is plain http and not on this host")
		}
		to = id.endpoint
		q.Set("api-version", "2019-08-01")
		header.Set("X-IDENTITY-HEADER", id.endpointHeader)
	} else {
		q.Set("api-version", "2018-02-01")
		header.Set("Metadata", "true")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, to+"?"+q.Encode(), nil) // #nosec G704 -- the platform's identity endpoint (checked above) or the fixed metadata address
	if err != nil {
		return "", 0, err
	}
	req.Header = header
	return id.ask(req, []byte(id.endpointHeader), true)
}

func (id identity) ask(req *http.Request, sent []byte, metadata bool) (string, time.Duration, error) {
	raw, resp, err := link.Send(id.client, req)
	if err != nil {
		return "", 0, err
	}
	defer clear(raw)
	if resp.StatusCode == http.StatusOK {
		return link.Token(raw)
	}
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &e)
	err = link.Refused(resp.StatusCode, e.Error+" "+e.Description, sent)
	// The metadata service is being updated when it answers 404 or 410; Entra
	// ID says temporarily_unavailable. Both ask to be tried again.
	if metadata && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone) || e.Error == "temporarily_unavailable" {
		err = kms.Unavailable(err)
	}
	return "", 0, err
}
