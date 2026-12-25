package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"

	"github.com/xogtatech/artio-keyring/core/rotation"
)

// cmdRotation reports where the estate sits: how many keys under each KEK
// version, and which versions this vault can still open.
//
// The two are printed together because the interesting state is the gap
// between them. A version with keys under it that the vault cannot open is a
// vault started without a key it needs, and it is invisible if only one of the
// two numbers is shown.
func cmdRotation(c *client, args []string) int {
	fs := flag.NewFlagSet("rotation", flag.ExitOnError)
	_ = fs.Parse(args)

	body, code, err := c.do(http.MethodGet, "/v1/rotation", nil, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "vault returned %d: %v\n", code, body["error"])
		return 1
	}

	problems := printCoverage("operational", "keys", body)
	// A vault of an earlier release does not say it, which is not the same as having none.
	if restricted, said := body["restricted"].(map[string]any); said {
		problems += printCoverage("restricted", "retained copies", restricted)
	} else {
		fmt.Println("restricted KEK: this vault does not say what is under it; keep every version of it")
	}
	if problems > 0 {
		// Not an error: the operator asked what the state is, and this is the
		// state. It is a non-zero exit so a check running this notices.
		fmt.Fprintln(os.Stderr,
			"\nkeys exist under a version this vault cannot open; supply it in ARTIO_KEYRING_KEK_PRIOR, "+
				"or in ARTIO_KEYRING_KEK_RESTRICTED_PRIOR for the restricted KEK")
		return 1
	}
	return 0
}

// printCoverage prints what is under each version of one KEK, and returns how many of them
// the vault cannot open.
func printCoverage(kind, rows string, body map[string]any) (problems int) {
	current := int(numberOf(body["current_version"]))
	held := map[int]bool{}
	for _, version := range listOf(body["unwrappable_versions"]) {
		held[int(numberOf(version))] = true
	}
	byVersion, _ := body["keys_by_version"].(map[string]any)
	versions := make([]int, 0, len(byVersion))
	for name := range byVersion {
		n, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		versions = append(versions, n)
	}
	sort.Ints(versions)

	fmt.Printf("current %s KEK version: %d\n", kind, current)
	if len(versions) == 0 {
		fmt.Printf("  no %s\n", rows)
	}
	for _, version := range versions {
		note := ""
		switch {
		case !held[version]:
			note = "  ** this vault holds no key for these **"
			problems++
		case version == current:
			note = "  (current)"
		default:
			note = "  (awaiting rotation)"
		}
		fmt.Printf("  version %-3d %10.0f %s%s\n", version, numberOf(byVersion[strconv.Itoa(version)]), rows, note)
	}
	return problems
}

// cmdRotate moves keys off one version onto the current one.
//
// The authorization is a file rather than a set of flags: it is the record of a
// merged pull request, it is what the vault verifies, and an operator should be
// handing over the thing the forge produced rather than retyping its contents.
func cmdRotate(c *client, args []string) int {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	kind := fs.String("kind", operational, "the KEK to rotate: operational, which wraps the subjects' keys, or "+
		"restricted, which wraps the copies retained past an erasure. Each needs an authorization of its own")
	from := fs.Int("from", 0, "KEK version to move keys off")
	batch := fs.Int("batch", 1000, "keys per transaction")
	authPath := fs.String("authorization", "",
		"path to the approved rotation authorization, as JSON")
	_ = fs.Parse(args)

	if *kind != operational && *kind != restricted {
		fmt.Fprintf(os.Stderr, "there is no %q KEK; -kind is operational or restricted\n", *kind)
		return 2
	}
	if *from <= 0 {
		fmt.Fprintln(os.Stderr, "rotate needs -from, the version to move keys off")
		return 2
	}
	if *authPath == "" {
		fmt.Fprintln(os.Stderr,
			"rotate needs -authorization: a rotation is approved before it runs")
		return 2
	}
	raw, err := os.ReadFile(*authPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading the authorization: %v\n", err)
		return 2
	}
	// Strict: a misspelt key (an "Aprovals") is refused here, naming it,
	// rather than sent as an authorization with nothing in that field.
	var authorization rotation.Authorization
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&authorization); err != nil {
		fmt.Fprintf(os.Stderr, "the authorization is not a rotation authorization: %v\n", err)
		return 2
	}
	if dec.More() {
		fmt.Fprintln(os.Stderr, "the authorization has trailing data after the JSON document")
		return 2
	}

	// One call moves a bounded number of keys, so this loops. A rotation of a
	// large estate takes far longer than any timeout worth setting, and the
	// work already done survives a stopped loop — each batch commits, and a
	// row is finished when it records the current version. Interrupting this
	// and running it again tomorrow loses nothing.
	//
	// Among rows that do not open a call can move nothing and still have others behind them, so
	// the vault says where it was, and is told that by the next call.
	total, since, place := 0, 0, ""
	for pass := 1; ; pass++ {
		ask := map[string]any{"from": *from, "batch": *batch, "authorization": authorization}
		if *kind != operational { // a vault of an earlier release knows one kind, and refuses the field
			ask["kind"] = *kind
		}
		if place != "" {
			ask["place"] = place
		}
		body, code, err := c.do(http.MethodPost, "/v1/rotate", ask, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if code == http.StatusForbidden {
			// The common outcome, and not a malfunction: the approval did not
			// carry. The vault's message says which rule failed.
			fmt.Fprintf(os.Stderr, "refused: %v\n", body["error"])
			return 1
		}
		if code != http.StatusOK && code != http.StatusUnprocessableEntity {
			fmt.Fprintf(os.Stderr, "vault returned %d: %v\n", code, body["error"])
			explainPaused(code, body)
			return 1
		}
		moved := int(numberOf(body["rewrapped"]))
		remaining := int(numberOf(body["remaining"]))
		total += moved
		since += moved
		fmt.Printf("pass %d: %d keys (%d total), %d still on version %.0f\n",
			pass, moved, total, remaining, numberOf(body["from"]))
		if code == http.StatusUnprocessableEntity {
			fmt.Fprintf(os.Stderr, "%v\nKEEP the %s KEK version %d, and any other copy of it: those are damaged, or under another KEK of that number\n",
				body["error"], *kind, *from)
			return 1
		}
		if remaining == 0 {
			return finished(c, *kind, *from)
		}
		if place, _ = body["place"].(string); place != "" {
			continue
		}
		if since == 0 {
			// Nothing moved and something remains: rows are locked by another
			// rotation, or hold a version this vault cannot open. Either way
			// looping would spin.
			fmt.Fprintf(os.Stderr,
				"no progress with %d keys left; another rotation may be running, "+
					"or those rows record a version this vault cannot open\n", remaining)
			return 1
		}
		since = 0 // from the first row again, for what others held
	}
}

const (
	operational = "operational"
	restricted  = "restricted"
)

// finished says what a rotation that is through has left. Both KEKs can have the number, and
// whoever reads this may be about to destroy both, so it says what is under the other one.
func finished(c *client, kind string, from int) int {
	fmt.Printf("no row is under the %s KEK version %d any more; that KEK can be retired\n", kind, from)
	body, code, err := c.do(http.MethodGet, "/v1/rotation", nil, true)
	other, rows := restricted, "retained copies"
	coverage, said := body[restricted].(map[string]any)
	if kind == restricted {
		other, rows, coverage, said = operational, "keys", body, true
	}
	if err != nil || code != http.StatusOK || !said {
		fmt.Printf("KEEP every version of the %s KEK: the vault does not say what is under it\n", other)
		return 0
	}
	byVersion, _ := coverage["keys_by_version"].(map[string]any)
	current := int(numberOf(coverage["current_version"]))
	for name, n := range byVersion {
		if version, err := strconv.Atoi(name); err == nil && version != current && numberOf(n) > 0 {
			fmt.Printf("KEEP the %s KEK version %d: %.0f %s are under it. \"artio-keyring rotate -kind %s -from %d\" moves them, "+
				"with an authorization of its own\n", other, version, numberOf(n), rows, other, version)
		}
	}
	return 0
}

func numberOf(value any) float64 {
	n, _ := value.(float64)
	return n
}

func listOf(value any) []any {
	out, _ := value.([]any)
	return out
}
