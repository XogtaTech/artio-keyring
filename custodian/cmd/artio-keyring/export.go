package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/xogtatech/artio-keyring/core/sealed"
)

// The recipient's side of a sealed export (artio-keyringd's POST
// /v1/reveal/export). The export is HPKE-sealed to the recipient's
// MLKEM768-X25519 public key; the recipient keeps the private key and nothing
// in the platform holds it. These two commands touch no vault and read no
// vault credential:
//
//	artio-keyring export-keygen -pub recipient.pub -priv recipient.key
//	artio-keyring export-open -in export.sealed -priv recipient.key > values.ndjson 2> manifest.json
//
// export-keygen prints {"recipient_key": "<hex>", "fingerprint": "sha256:..."}:
// the hex is what an export request sends as recipient_key, and either form
// is what the grant names in its recipients.
//
// export-open prints one JSON object per row, {"row": i, "value": "..."}, in
// the order the values were sent, then the manifest on stderr. It exits
// non-zero, after printing what it read, if the artifact does not open or is
// short. The output holds revealed values: keep it only where the export was
// approved to go, and delete it by expires_at.

func cmdExportKeygen(args []string) int {
	fs := flag.NewFlagSet("export-keygen", flag.ContinueOnError)
	pubOut := fs.String("pub", "", "public key output (1,216 raw bytes)")
	privOut := fs.String("priv", "", "private key output (the 32-byte seed, mode 0600)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pubOut == "" || *privOut == "" {
		fmt.Fprintln(os.Stderr, "export-keygen needs -pub and -priv")
		return 2
	}
	if err := exportKeygen(os.Stdout, *pubOut, *privOut); err != nil {
		fmt.Fprintln(os.Stderr, "export-keygen:", err)
		return 1
	}
	return 0
}

func exportKeygen(out io.Writer, pubPath, privPath string) error {
	priv, err := sealed.GenerateKey()
	if err != nil {
		return err
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return err
	}
	pub := priv.PublicKey().Bytes()
	if err := writeNew(privPath, privBytes); err != nil {
		return err
	}
	if err := writeNew(pubPath, pub); err != nil {
		return errors.Join(err, os.Remove(privPath)) // half a pair is of no use, and in the way of the next try
	}
	return json.NewEncoder(out).Encode(map[string]string{
		"recipient_key": hex.EncodeToString(pub), "fingerprint": fingerprint(pub),
	})
}

// writeNew writes a file that is not there yet. One that is may be an earlier key, whose exports nobody
// could open any more, or be open to others, or lead elsewhere.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the path the operator names on this local CLI
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path)) // a part of a key is of no use, and in the way of the next try
	}
	return nil
}

func cmdExportOpen(args []string) int {
	fs := flag.NewFlagSet("export-open", flag.ContinueOnError)
	in := fs.String("in", "", "the sealed export")
	privPath := fs.String("priv", "", "the recipient's private key (from export-keygen)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || *privPath == "" {
		fmt.Fprintln(os.Stderr, "export-open needs -in and -priv")
		return 2
	}
	if err := exportOpen(os.Stdout, os.Stderr, *in, *privPath); err != nil {
		fmt.Fprintln(os.Stderr, "export-open:", err)
		return 1
	}
	return 0
}

func exportOpen(out, meta io.Writer, sealedPath, privPath string) error {
	privBytes, err := os.ReadFile(privPath) // #nosec G304 -- -priv, the recipient key file the operator names on this local CLI
	if err != nil {
		return err
	}
	priv, err := sealed.ParsePrivateKey(privBytes)
	clear(privBytes)
	if err != nil {
		return fmt.Errorf("bad private key: %w", err)
	}
	f, err := os.Open(sealedPath) // #nosec G304 -- -in, the sealed file the operator names on this local CLI
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(out)
	opened := 0
	m, err := sealed.Open(f, priv, func(row []byte) error {
		// Each row is one value, JSON-encoded: see keyvault/api/reveal_export.go.
		var v string
		if err := json.Unmarshal(row, &v); err != nil {
			return errors.New("a row is not a JSON string")
		}
		opened++
		return enc.Encode(map[string]any{"row": opened - 1, "value": v})
	})
	if m.Rows != 0 || m.RequestID != "" {
		_ = json.NewEncoder(meta).Encode(map[string]any{
			"recipient": m.Recipient, "requester": m.Requester, "request_id": m.RequestID,
			"created_at": m.CreatedAt, "expires_at": m.ExpiresAt, "expired": m.Expired(time.Now()),
			"approvals": m.Approvals, "rows": m.Rows, "opened": opened,
		})
	}
	if err == nil && opened != m.Rows {
		return fmt.Errorf("the export is short: %d of %d rows", opened, m.Rows)
	}
	return err
}

// fingerprint is how a grant may name a recipient key: "sha256:" and the hex
// SHA-256 of its bytes, as keyvault/reveal.RecipientFingerprint makes it.
func fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}
