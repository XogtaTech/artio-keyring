package main

import "testing"

func TestGetenvPrefersNewName(t *testing.T) {
	t.Setenv("ARTIO_KEYRING_DSN", "new")
	t.Setenv("KEYRING_DSN", "old")
	if got := getenv("ARTIO_KEYRING_DSN"); got != "new" {
		t.Fatalf("got %q, want the ARTIO_ value", got)
	}
}

func TestGetenvFallsBackToLegacyName(t *testing.T) {
	t.Setenv("KEYRING_DSN", "old")
	if got := getenv("ARTIO_KEYRING_DSN"); got != "old" {
		t.Fatalf("got %q, want the legacy value", got)
	}
}

func TestGetenvSetButEmptyDoesNotFallBack(t *testing.T) {
	t.Setenv("ARTIO_KEYRING_DSN", "")
	t.Setenv("KEYRING_DSN", "old")
	if got := getenv("ARTIO_KEYRING_DSN"); got != "" {
		t.Fatalf("got %q: an explicitly empty new name must win", got)
	}
}
