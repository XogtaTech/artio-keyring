package azurekv

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/kms"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/kmstest/cloudfake"
)

const custodian, denied = "11112222-bbbb-3333-cccc-4444dddd5555", "99992222-bbbb-3333-cccc-4444dddd5555"

// newAt is a provider for the vault and Entra ID at url, with the variables
// given in pairs.
func newAt(t *testing.T, url, ca string, secrets map[string]string, vars ...string) *Provider {
	t.Helper()
	for _, name := range []string{"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_FEDERATED_TOKEN_FILE", "IDENTITY_ENDPOINT", "IDENTITY_HEADER"} {
		t.Setenv(name, "")
	}
	if strings.Contains(url, "127.0.0.1") {
		t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // a KMS on this machine is for tests alone
	}
	t.Setenv("AZURE_KMS_VAULT_URL", url)
	t.Setenv("AZURE_AUTHORITY_HOST", url)
	t.Setenv("AZURE_KMS_CACERT", ca)
	for i := 0; i < len(vars); i += 2 {
		t.Setenv(vars[i], vars[i+1])
	}
	p, err := New(kmstest.Secrets(secrets))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fake(t *testing.T, kty string) *cloudfake.Azure {
	kmstest.ClearEnv(t)
	a := cloudfake.NewAzure(t)
	for _, key := range []string{"one", "two"} {
		a.AddKey(key, kty)
		a.Allow(custodian, key, "read", "wrap/action", "unwrap/action")
	}
	return a
}

func supplied(token string) map[string]string {
	return map[string]string{"AZURE_KMS_ACCESS_TOKEN": token}
}

func TestConformance(t *testing.T) {
	for _, kty := range []string{"RSA", "RSA-HSM", "oct-HSM"} {
		for _, misbehaves := range []string{"the vault", "Entra ID", "the metadata service"} {
			t.Run(kty+", "+misbehaves+" misbehaves", func(t *testing.T) {
				a := fake(t, kty)
				secret, federated := a.Application(custodian, false), cloudfake.File(t, "token", a.Application(denied, true))
				token := a.Token(custodian)
				kmstest.Run(t, kmstest.Fixture{
					Provider: newAt(t, a.URL, a.CAFile, map[string]string{"AZURE_CLIENT_SECRET": secret},
						"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian),
					Denied: newAt(t, a.URL, a.CAFile, nil,
						"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", denied, "AZURE_FEDERATED_TOKEN_FILE", federated),
					Key: "one", OtherKey: "two",
					RollOver: func(*testing.T) { a.Rotate("one") },
					At: func(t *testing.T, url, ca string) kms.Provider {
						switch misbehaves {
						case "the vault":
							return newAt(t, url, ca, supplied(token))
						case "Entra ID":
							return newAt(t, url, ca, map[string]string{"AZURE_CLIENT_SECRET": secret},
								"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian)
						}
						p := newAt(t, url, ca, nil)
						p.identity.metadata = url
						p.login.Login = p.identity.token
						return p
					},
					Secrets: a.Secrets(),
				})
			})
		}
	}
}

func TestIdentities(t *testing.T) {
	a := fake(t, "RSA-HSM")
	for _, who := range []string{cloudfake.AzureManaged, cloudfake.AzureAssigned} {
		a.Allow(who, "one", "read", "wrap/action", "unwrap/action")
	}
	secret := a.Application(custodian, false)
	const federated = "33332222-bbbb-3333-cccc-4444dddd5555"
	a.Allow(federated, "one", "read", "wrap/action", "unwrap/action")
	file := cloudfake.File(t, "token", a.Application(federated, true)+"\n")
	login := "POST /" + cloudfake.AzureTenant + "/oauth2/v2.0/token"
	for name, c := range map[string]struct {
		secrets map[string]string
		vars    []string
		want    string
	}{
		"a supplied token":         {supplied(a.Token(custodian)), nil, ""},
		"an application's secret":  {map[string]string{"AZURE_CLIENT_SECRET": secret}, []string{"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian}, login},
		"workload identity":        {nil, []string{"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", federated, "AZURE_FEDERATED_TOKEN_FILE", file}, login},
		"the machine's identity":   {nil, nil, "GET /metadata/identity/oauth2/token"},
		"one assigned to it":       {nil, []string{"AZURE_CLIENT_ID", cloudfake.AzureAssigned}, "GET /metadata/identity/oauth2/token"},
		"the App Service's":        {nil, []string{"IDENTITY_ENDPOINT", a.URL + "/msi/token", "IDENTITY_HEADER", a.IdentityHeader}, "GET /msi/token"},
		"one assigned to that too": {nil, []string{"IDENTITY_ENDPOINT", a.URL + "/msi/token", "IDENTITY_HEADER", a.IdentityHeader, "AZURE_CLIENT_ID", cloudfake.AzureAssigned}, "GET /msi/token"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newAt(t, a.URL, a.CAFile, c.secrets, c.vars...)
			p.identity.metadata = a.URL
			p.login.Login = p.identity.token
			a.Requests()
			dk, err := p.Create(t.Context(), "one", "x")
			if err != nil {
				t.Fatal(err)
			}
			got, ref, err := p.Open(t.Context(), "one", dk.Sealed, "x")
			if err != nil || !bytes.Equal(got, dk.Key) || ref == "" || dk.Ref == "" || ref == dk.Ref {
				t.Fatalf("refs %q and %q, %v", dk.Ref, ref, err)
			}
			asked := a.Requests()
			if c.want == "" {
				asked = append([]string{""}, asked...)
			}
			if len(asked) != 4 || asked[0] != c.want { // one login, reading the key, wrapping, unwrapping
				t.Errorf("asked %q", asked)
			}
		})
	}
}

// The stored form names the very version that wrapped and the algorithm, and
// opening uses those. The current version is chosen anew for each data key.
func TestTheExactVersionIsKept(t *testing.T) {
	for kty, alg := range map[string]string{"RSA": "RSA-OAEP-256", "RSA-HSM": "RSA-OAEP-256", "oct-HSM": "A256KW"} {
		a := fake(t, kty)
		p := newAt(t, a.URL, a.CAFile, supplied(a.Token(custodian)))
		k := a.AddKey("three", kty)
		a.Allow(custodian, "three", "read", "wrap/action", "unwrap/action")
		old, err := p.Create(t.Context(), "three", "")
		if err != nil {
			t.Fatal(err)
		}
		a.Rotate("three")
		dk, err := p.Create(t.Context(), "three", "")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(old.Sealed, alg+":"+k.Versions[0].ID+":") || !strings.HasPrefix(dk.Sealed, alg+":"+k.Versions[1].ID+":") {
			t.Errorf("sealed as %.60s and, after a roll-over, %.60s", old.Sealed, dk.Sealed)
		}
		a.Requests()
		if got, _, err := p.Open(t.Context(), "three", old.Sealed, ""); err != nil || !bytes.Equal(got, old.Key) {
			t.Errorf("%s: after a roll-over: %v", kty, err)
		}
		if got := a.Requests(); !slices.Equal(got, []string{"POST /keys/three/" + k.Versions[0].ID + "/unwrapkey"}) {
			t.Errorf("asked %q", got)
		}
		// The old version is disabled: what it wrapped is refused, the rest opens.
		k.Versions[0].Disabled = true
		if _, _, err := p.Open(t.Context(), "three", old.Sealed, ""); err == nil || errors.Is(err, kms.ErrUnavailable) || !strings.Contains(err.Error(), "KeyDisabled") {
			t.Errorf("%s: a disabled version: %v", kty, err)
		}
		if _, _, err := p.Open(t.Context(), "three", dk.Sealed, ""); err != nil {
			t.Errorf("%s: %v", kty, err)
		}
	}
}

// Nothing in the file chooses a weaker algorithm, another key or another path,
// and the vault is not asked to.
func TestTheSealedFormMayNotChooseMore(t *testing.T) {
	a := fake(t, "RSA")
	p := newAt(t, a.URL, a.CAFile, supplied(a.Token(custodian)))
	dk, err := p.Create(t.Context(), "one", "")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Split(dk.Sealed, ":")
	a.Requests()
	for _, bad := range []string{
		"RSA-OAEP:" + f[1] + ":" + f[2], "RSA1_5:" + f[1] + ":" + f[2], "A128KW:" + f[1] + ":" + f[2], ":" + f[1] + ":" + f[2],
		f[0] + "::" + f[2], f[0] + ":../two/" + f[1] + ":" + f[2], f[0] + ":" + f[1] + ":", f[0] + ":" + f[1] + ":not base64",
		f[0] + ":" + f[1], dk.Sealed + ":more",
	} {
		if _, _, err := p.Open(t.Context(), "one", bad, ""); err == nil || errors.Is(err, kms.ErrUnavailable) {
			t.Errorf("%.50s: err = %v", bad, err)
		}
	}
	if got := a.Requests(); len(got) != 0 {
		t.Errorf("the vault was asked: %q", got)
	}
}

// Only the kinds of key with a pinned algorithm are used.
func TestAnotherKindOfKeyIsRefused(t *testing.T) {
	a := fake(t, "RSA")
	a.AddKey("ec", "EC-HSM")
	a.Allow(custodian, "ec", "read", "wrap/action")
	p := newAt(t, a.URL, a.CAFile, supplied(a.Token(custodian)))
	a.Requests()
	if _, err := p.Create(t.Context(), "ec", ""); err == nil || !strings.Contains(err.Error(), "EC-HSM") {
		t.Errorf("err = %v", err)
	}
	if got := a.Requests(); len(got) != 1 {
		t.Errorf("asked %q, want the key read and nothing more", got)
	}
	if got := p.Warnings(t.Context(), "ec"); len(got) != 1 || !strings.Contains(got[0], "EC-HSM") {
		t.Errorf("warnings %q", got)
	}
}

func TestAnAnswerFromAnotherVersionIsRefused(t *testing.T) {
	kmstest.ClearEnv(t)
	version, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	key := base64Key()
	for _, kid := range []string{"https://v.vault.azure.net/keys/one/" + other, "https://v.vault.azure.net/keys/two/" + version, "https://v.vault.azure.net/secrets/one/" + version, ""} {
		kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
			return newAt(t, url, ca, supplied("tok"))
		}}, "RSA-OAEP-256:"+version+":AAAA", []kmstest.Answer{{Name: "used " + kid, Status: 200, Body: `{"kid":"` + kid + `","value":"` + key + `"}`}})
	}
}

func base64Key() string { return b64.EncodeToString(bytes.Repeat([]byte{7}, 32)) }

func TestAnExpiredTokenIsRenewed(t *testing.T) {
	a := fake(t, "RSA")
	p := newAt(t, a.URL, a.CAFile, map[string]string{"AZURE_CLIENT_SECRET": a.Application(custodian, false)},
		"AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian)
	dk, err := p.Create(t.Context(), "one", "")
	if err != nil {
		t.Fatal(err)
	}
	a.Expire()
	if _, _, err := p.Open(t.Context(), "one", dk.Sealed, ""); err != nil {
		t.Errorf("after the token ran out: %v", err)
	}
}

// The form is https://learn.microsoft.com/en-us/azure/key-vault/general/authentication-requests-and-responses#handling-error-responses
// and the statuses https://learn.microsoft.com/en-us/azure/key-vault/general/rest-error-codes
func TestDocumentedErrors(t *testing.T) {
	kmstest.ClearEnv(t)
	e := func(name string, status int, code string, again bool) kmstest.Answer {
		body, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": "words"}})
		return kmstest.Answer{Name: name, Status: status, Body: string(body), Again: again}
	}
	kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
		return newAt(t, url, ca, supplied("tok"))
	}}, "RSA-OAEP-256:"+strings.Repeat("a", 32)+":AAAA", []kmstest.Answer{
		e("invalid", 400, "BadParameter", false),
		e("no login", 401, "Unauthorized", false),
		e("denied, or disabled", 403, "Forbidden", false),
		e("no such key, or deleted", 404, "KeyNotFound", false),
		e("deleted and recoverable", 409, "Conflict", false),
		e("throttled", 429, "Throttled", true),
		e("internal", 500, "InternalServerError", true),
		e("unavailable", 503, "ServiceUnavailable", true),
	})
}

// https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes and
// https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token#error-handling
func TestDocumentedLoginErrors(t *testing.T) {
	kmstest.ClearEnv(t)
	sealed := "RSA-OAEP-256:" + strings.Repeat("a", 32) + ":AAAA"
	body := func(code string) string { return `{"error":"` + code + `","error_description":"words"}` }
	kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
		return newAt(t, url, ca, map[string]string{"AZURE_CLIENT_SECRET": "s"}, "AZURE_TENANT_ID", "t", "AZURE_CLIENT_ID", custodian)
	}}, sealed, []kmstest.Answer{
		{Name: "Entra: a wrong secret", Status: 401, Body: body("invalid_client")},
		{Name: "Entra: no such tenant", Status: 400, Body: body("invalid_request")},
		{Name: "Entra: not found", Status: 404, Body: body("not_found")},
		{Name: "Entra: busy", Status: 400, Body: body("temporarily_unavailable"), Again: true},
		{Name: "Entra: throttled", Status: 429, Again: true},
		{Name: "Entra: down", Status: 503, Again: true},
	})
	kmstest.Answers(t, kmstest.Fixture{Key: "one", At: func(t *testing.T, url, ca string) kms.Provider {
		p := newAt(t, url, ca, nil)
		p.identity.metadata = url
		p.login.Login = p.identity.token
		return p
	}}, sealed, []kmstest.Answer{
		{Name: "metadata: no such identity", Status: 400, Body: body("invalid_request")},
		{Name: "metadata: updating", Status: 404, Again: true},
		{Name: "metadata: updating, longer", Status: 410, Again: true},
		{Name: "metadata: throttled", Status: 429, Again: true},
		{Name: "metadata: down", Status: 500, Body: body("unknown"), Again: true},
	})
}

func TestWarnings(t *testing.T) {
	a := fake(t, "RSA-HSM")
	k := a.AddKey("three", "RSA-HSM")
	a.Allow(custodian, "three", "read", "wrap/action")
	a.Allow("wraps-only", "one", "wrap/action")
	p := newAt(t, a.URL, a.CAFile, supplied(a.Token(custodian)))
	if got := append(p.Warnings(t.Context(), "three"), newAt(t, a.URL, a.CAFile, supplied(a.Token("wraps-only"))).Warnings(t.Context(), "one")...); len(got) != 0 {
		t.Errorf("warnings about a sound key, or one that may not be read: %q", got)
	}
	sound := *k
	for _, c := range []struct {
		change func()
		want   string
	}{
		{func() { k.Versions[0].Disabled = true }, "disabled"},
		{func() { k.Kty = "RSA" }, "not by an HSM"},
		{func() { k.RecoveryLevel = "Recoverable+Purgeable" }, "purge protection"},
		{func() { k.Expires = time.Now().Add(-time.Hour).Unix() }, "expires at"},
		{func() { k.Ops = []string{"wrapKey"} }, "unwrapKey"},
		{func() { k.Exportable = true }, "exportable"},
	} {
		c.change()
		if got := p.Warnings(t.Context(), "three"); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("warnings %q, want one about %q", got, c.want)
		}
		*k = sound
		k.Versions[0].Disabled = false
	}
}

func TestSettingsAreReadOnce(t *testing.T) {
	a, b := fake(t, "RSA"), fake(t, "RSA")
	pa := newAt(t, a.URL, a.CAFile, map[string]string{"AZURE_CLIENT_SECRET": a.Application(custodian, false)}, "AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian)
	pb := newAt(t, b.URL, b.CAFile, map[string]string{"AZURE_CLIENT_SECRET": b.Application(custodian, false)}, "AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian)
	kmstest.ClearEnv(t)
	t.Setenv("HOME", t.TempDir())
	for p, own := range map[*Provider]*cloudfake.Azure{pa: a, pb: b} {
		a.Requests()
		b.Requests()
		if _, err := p.Create(t.Context(), "one", ""); err != nil {
			t.Fatal(err)
		}
		if n, all := len(own.Requests()), len(a.Requests())+len(b.Requests()); n != 3 || all != 0 {
			t.Errorf("%d requests to its own vault and %d to the other", n, all)
		}
	}
}

func TestSettings(t *testing.T) {
	const vault = "https://my-vault.vault.azure.net"
	set := func(vars []string) {
		kmstest.ClearEnv(t)
		for _, n := range []string{"AZURE_KMS_VAULT_URL", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST", "IDENTITY_ENDPOINT", "IDENTITY_HEADER"} {
			t.Setenv(n, "")
		}
		for i := 0; i < len(vars); i += 2 {
			t.Setenv(vars[i], vars[i+1])
		}
	}
	for _, c := range []struct {
		vars   []string
		secret string
		want   string
	}{
		{nil, "", "is required"},
		{[]string{"AZURE_KMS_VAULT_URL", "http://my-vault.vault.azure.net"}, "", "https"},
		{[]string{"AZURE_KMS_VAULT_URL", "https://my-vault.vault.azure.net.evil.example"}, "", "not a vault"},
		{[]string{"AZURE_KMS_VAULT_URL", "https://v.privatelink.vault.azure.net"}, "", "not a vault"},
		{[]string{"AZURE_KMS_VAULT_URL", "https://127.0.0.1:1"}, "", "for tests"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_AUTHORITY_HOST", "https://login.partner.microsoftonline.cn"}, "", "not the login host"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_AUTHORITY_HOST", "https://127.0.0.1:1"}, "", "for tests"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "IDENTITY_ENDPOINT", "https://identity.example/", "IDENTITY_HEADER", "h"}, "", "not on this machine"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "IDENTITY_ENDPOINT", "http://10.0.0.1/", "IDENTITY_HEADER", "h"}, "", "not on this machine"},
		{[]string{"AZURE_KMS_VAULT_URL", vault + "/keys/k"}, "", "without a path"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_AUTHORITY_HOST", "https://login.example"}, "", "not the login host"},
		{[]string{"AZURE_KMS_VAULT_URL", vault}, "s", "AZURE_TENANT_ID and AZURE_CLIENT_ID"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_FEDERATED_TOKEN_FILE", "/t", "AZURE_CLIENT_ID", "c"}, "", "AZURE_TENANT_ID and AZURE_CLIENT_ID"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_FEDERATED_TOKEN_FILE", "/t", "AZURE_CLIENT_ID", "c", "AZURE_TENANT_ID", "t"}, "s", "one or the other"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "AZURE_FEDERATED_TOKEN_FILE", "/t", "AZURE_CLIENT_ID", "c", "AZURE_TENANT_ID", "../x"}, "", "not a tenant"},
		{[]string{"AZURE_KMS_VAULT_URL", vault, "IDENTITY_ENDPOINT", "http://localhost:40342/metadata/identity/oauth2/token"}, "", "Azure Arc"},
	} {
		set(c.vars)
		if _, err := New(kmstest.Secrets(map[string]string{"AZURE_CLIENT_SECRET": c.secret})); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want %q", c.vars, err, c.want)
		}
	}
	// Which token is asked for, and of whom, follows from where the vault is.
	for vault, want := range map[string]string{
		"https://v.vault.azure.net":              "https://vault.azure.net https://login.microsoftonline.com",
		"https://H.ManagedHSM.azure.net/":        "https://managedhsm.azure.net https://login.microsoftonline.com",
		"https://v.vault.usgovcloudapi.net":      "https://vault.usgovcloudapi.net https://login.microsoftonline.us",
		"https://h.managedhsm.usgovcloudapi.net": "https://managedhsm.usgovcloudapi.net https://login.microsoftonline.us",
		"https://v.vault.azure.cn":               "https://vault.azure.cn https://login.partner.microsoftonline.cn",
	} {
		set([]string{"AZURE_KMS_VAULT_URL", vault})
		p, err := New(kmstest.Secrets(nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.identity.resource + " " + p.identity.authority; got != want {
			t.Errorf("%s: a token for %s", vault, got)
		}
	}
	for _, good := range []string{"http://127.0.0.1:41111/msi/token", "http://localhost:42356/msi/token", "http://169.254.130.3:8081/msi/token"} {
		set([]string{"AZURE_KMS_VAULT_URL", vault, "IDENTITY_ENDPOINT", good, "IDENTITY_HEADER", "h"})
		if _, err := New(kmstest.Secrets(nil)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

// A Managed HSM takes tokens for itself and not for Key Vault, and a vault the
// other way round.
func TestATokenIsForOneService(t *testing.T) {
	a := fake(t, "oct-HSM")
	a.Resource = "https://managedhsm.azure.net"
	secret := map[string]string{"AZURE_CLIENT_SECRET": a.Application(custodian, false)}
	p := newAt(t, a.URL, a.CAFile, secret, "AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian)
	if _, err := p.Create(t.Context(), "one", ""); err == nil || errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("with a token for Key Vault: err = %v", err)
	}
	p.identity.resource = a.Resource // which New takes from the HSM's name: TestSettings
	p.login.Login = p.identity.token
	if _, err := p.Create(t.Context(), "one", ""); err != nil {
		t.Error(err)
	}
}

// A token endpoint that sends the request back does not put the credential in
// an error, as it was or as the form escaped it.
func TestALoginThatIsRefusedTellsNothing(t *testing.T) {
	kmstest.ClearEnv(t)
	const secret = "A1b~C2+d/not-a-real-secret"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": string(body) + " " + secret})
	}))
	defer srv.Close()
	ca := cloudfake.File(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	p := newAt(t, srv.URL, ca, map[string]string{"AZURE_CLIENT_SECRET": secret}, "AZURE_TENANT_ID", "t", "AZURE_CLIENT_ID", "c")
	if _, err := p.Create(t.Context(), "one", ""); err == nil || strings.Contains(err.Error(), "not-a-real-secret") || !strings.Contains(err.Error(), "invalid_client") {
		t.Errorf("err = %v", err)
	}
}

// The vault refuses to wrap, after it was read, and repeats what it was sent.
func TestAWrapThatIsRefusedTellsNothing(t *testing.T) {
	kmstest.ClearEnv(t)
	var sent struct{ Value string }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.Copy(w, strings.NewReader(`{"key":{"kid":"https://v.vault.azure.net/keys/one/`+strings.Repeat("a", 32)+`","kty":"RSA"}}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&sent)
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "Forbidden", "message": sent.Value + " " + r.Header.Get("Authorization")}})
	}))
	defer srv.Close()
	ca := cloudfake.File(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	_, err := newAt(t, srv.URL, ca, supplied("a-token")).Create(t.Context(), "one", "")
	if err == nil || len(sent.Value) != 43 || strings.Contains(err.Error(), sent.Value) || strings.Contains(err.Error(), "a-token") {
		t.Errorf("err = %v", err)
	}
}

func TestWhere(t *testing.T) {
	kmstest.ClearEnv(t)
	seen := map[string]bool{}
	for _, vault := range []string{"https://a.vault.azure.net", "https://b.vault.azure.net", "https://a.managedhsm.azure.net", "https://a.vault.azure.cn"} {
		p := newAt(t, vault, "", supplied("tok"), "AZURE_AUTHORITY_HOST", "")
		w, err := p.Where("k")
		if err != nil || seen[w.Address] || w.Address != vault {
			t.Errorf("%s: %+v, %v", vault, w, err)
		}
		seen[w.Address] = true
		for _, bad := range []string{"k/0123", "K"} {
			if _, err := p.Where(bad); err == nil {
				t.Errorf("%s is a key", bad)
			}
		}
	}
	// One vault, however it is written, is one place.
	for _, same := range []string{"https://A.Vault.azure.net/", "https://a.vault.azure.net:443"} {
		if w, err := newAt(t, same, "", supplied("tok"), "AZURE_AUTHORITY_HOST", "").Where("k"); err != nil || w.Address != "https://a.vault.azure.net" {
			t.Errorf("%s: %+v, %v", same, w, err)
		}
	}
}

// What is sent to the login host as a token is one.
func TestAFileThatHoldsNoTokenIsNotSent(t *testing.T) {
	a := fake(t, "RSA")
	p := newAt(t, a.URL, a.CAFile, nil, "AZURE_TENANT_ID", cloudfake.AzureTenant, "AZURE_CLIENT_ID", custodian,
		"AZURE_FEDERATED_TOKEN_FILE", cloudfake.File(t, "other", "another-services-secret-id\n"))
	_, err := p.Create(t.Context(), "one", "")
	if err == nil || !strings.Contains(err.Error(), "no signed token") || strings.Contains(err.Error(), "another-services") || len(a.Requests()) != 0 {
		t.Errorf("err = %v", err)
	}
}
