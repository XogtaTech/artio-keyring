package cloudfake

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestServe is no test by itself. It keeps one of the servers running for a
// script (testenv/cloud.sh), with the keys and rights that $CLOUDFAKE_DIR/grants
// says, "<who> <key> create|open" to a line. It writes the environment of each
// identity beside it, and an audit, makes a new version of a key when the script
// puts down rollover.<key>, and ends when it puts down stop. A request that the
// protocol does not have fails it.
func TestServe(t *testing.T) {
	dir := os.Getenv("CLOUDFAKE_DIR")
	if dir == "" {
		t.Skip("CLOUDFAKE_DIR is not set; run `make test-clouds`")
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	raw, err := os.ReadFile(at("grants"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(at("audit"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	audit := func(request string, status int, id string) { fmt.Fprintln(log, request, status, id) }

	var (
		addKey, rotate func(key string)
		allow          func(who, key, right string)
		env            func(who string) []string
		secrets        func() []string
	)
	switch kms := os.Getenv("CLOUDFAKE_KMS"); kms {
	case "google":
		g := NewGoogle(t)
		g.Audit, rotate, secrets = audit, g.Rotate, g.Secrets
		addKey = func(key string) { g.AddKey(key) }
		allow = func(who, key, right string) {
			g.Allow(who+"@my-project.iam.gserviceaccount.com", key,
				map[string]string{"create": "cloudkms.cryptoKeyVersions.useToEncrypt", "open": "cloudkms.cryptoKeyVersions.useToDecrypt"}[right])
		}
		env = func(who string) []string {
			return []string{"GOOGLE_KMS_KEY_RING=" + g.Ring, "GOOGLE_KMS_ENDPOINT=" + g.URL, "GOOGLE_KMS_CACERT=" + g.CAFile,
				"GOOGLE_APPLICATION_CREDENTIALS=" + g.ServiceAccountFile(who+"@my-project.iam.gserviceaccount.com")}
		}
	case "azure":
		a := NewAzure(t)
		a.Audit, rotate, secrets = audit, a.Rotate, a.Secrets
		addKey = func(key string) { a.AddKey(key, "RSA-HSM") }
		allow = func(who, key, right string) {
			if right == "open" {
				a.Allow(who, key, "unwrap/action")
				return
			}
			a.Allow(who, key, "wrap/action", "read")
		}
		env = func(who string) []string {
			return []string{"AZURE_KMS_VAULT_URL=" + a.URL, "AZURE_AUTHORITY_HOST=" + a.URL, "AZURE_KMS_CACERT=" + a.CAFile,
				"AZURE_TENANT_ID=" + AzureTenant, "AZURE_CLIENT_ID=" + who, "AZURE_CLIENT_SECRET_FILE=" + File(t, "secret", a.Application(who, false))}
		}
	case "aws":
		w := NewAWS(t)
		w.Region = os.Getenv("CLOUDFAKE_REGION")
		arn := func(key string) string {
			return "arn:aws:kms:" + w.Region + ":" + os.Getenv("CLOUDFAKE_ACCOUNT") + ":key/" + key
		}
		w.Audit, rotate, secrets = audit, func(key string) { w.Rotate(arn(key)) }, w.Secrets
		addKey = func(key string) { w.AddKeyAt(arn(key)) }
		allow = func(who, key, right string) {
			w.Allow(who, arn(key), map[string]string{"create": "kms:GenerateDataKey", "open": "kms:Decrypt"}[right])
		}
		env = func(who string) []string {
			id, secret := w.User(who)
			return []string{"AWS_ENDPOINT_URL_KMS=" + w.URL, "AWS_CA_BUNDLE=" + w.CAFile, "AWS_ACCESS_KEY_ID=" + id,
				"AWS_SECRET_ACCESS_KEY_FILE=" + File(t, "secret", secret)}
		}
	default:
		t.Fatalf("no server for %q", kms)
	}
	write := func(name, content string) {
		// Beside it and then renamed, or a script that reads it meanwhile finds it empty.
		if err := os.WriteFile(at(name+".new"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(at(name+".new"), at(name)); err != nil {
			t.Fatal(err)
		}
	}
	keys, identities := map[string]bool{}, map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if !keys[f[1]] {
			addKey(f[1])
			keys[f[1]] = true
		}
		allow(f[0], f[1], f[2])
		if !identities[f[0]] {
			write(f[0]+".env", strings.Join(env(f[0]), "\n")+"\n")
			identities[f[0]] = true
		}
	}
	write("pid", fmt.Sprint(os.Getpid()))
	write("ready", "")
	for ; ; time.Sleep(100 * time.Millisecond) {
		write("secrets", strings.Join(secrets(), "\n")+"\n")
		for key := range keys {
			if _, err := os.Stat(at("rollover." + key)); err == nil {
				rotate(key)
				if err := os.Remove(at("rollover." + key)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := os.Stat(at("stop")); err == nil {
			return
		}
	}
}
