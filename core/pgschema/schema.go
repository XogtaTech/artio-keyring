// Package pgschema carries Artio Keyring's database schema.
//
// Embedded rather than shipped as a loose file so the binary and the schema it
// expects cannot drift apart, and so a test can stand up a real database
// without knowing where the repository is.
package pgschema

import _ "embed"

//go:embed schema.sql
var SQL string
