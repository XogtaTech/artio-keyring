package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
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

	fmt.Printf("current KEK version: %d\n", current)
	if len(versions) == 0 {
		fmt.Println("no keys yet")
		return 0
	}
	problems := 0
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
		fmt.Printf("  version %-3d %10.0f keys%s\n", version, numberOf(byVersion[strconv.Itoa(version)]), note)
	}
	if problems > 0 {
		// Not an error: the operator asked what the state is, and this is the
		// state. It is a non-zero exit so a check running this notices.
		fmt.Fprintln(os.Stderr,
			"\nkeys exist under a version this vault cannot open; supply it in KEYRING_KEK_PRIOR")
		return 1
	}
	return 0
}

// cmdRotate moves keys off one version onto the current one.
//
// The authorization is a file rather than a set of flags: it is the record of a
// merged pull request, it is what the vault verifies, and an operator should be
// handing over the thing the forge produced rather than retyping its contents.
func cmdRotate(c *client, args []string) int {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	from := fs.Int("from", 0, "KEK version to move keys off")
	batch := fs.Int("batch", 1000, "keys per transaction")
	authPath := fs.String("authorization", "",
		"path to the approved rotation authorization, as JSON")
	_ = fs.Parse(args)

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
	var authorization map[string]any
	if err := json.Unmarshal(raw, &authorization); err != nil {
		fmt.Fprintf(os.Stderr, "the authorization is not JSON: %v\n", err)
		return 2
	}

	body, code, err := c.do(http.MethodPost, "/v1/rotate", map[string]any{
		"from": *from, "batch": *batch, "authorization": authorization,
	}, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if code == http.StatusForbidden {
		// The common case, and it is not a malfunction: the approval did not
		// carry. The vault's message says which rule failed.
		fmt.Fprintf(os.Stderr, "refused: %v\n", body["error"])
		return 1
	}
	if code != http.StatusOK {
		fmt.Fprintf(os.Stderr, "vault returned %d: %v\n", code, body["error"])
		return 1
	}
	fmt.Printf("re-wrapped %.0f keys from version %.0f to %.0f in %v\n",
		numberOf(body["rewrapped"]), numberOf(body["from"]), numberOf(body["to"]),
		body["elapsed"])
	if remaining := numberOf(body["remaining"]); remaining > 0 {
		fmt.Printf("%.0f keys still record version %.0f; run again to finish\n",
			remaining, numberOf(body["from"]))
	} else {
		fmt.Printf("nothing records version %.0f any more; its key can be retired\n",
			numberOf(body["from"]))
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
