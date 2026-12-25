package kms_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/xogtatech/artio-keyring"

// The line in package kms, held: only package open knows the providers there
// are, by import or by name, and a provider knows nothing of what a data key
// is for. A new provider is added to the list below and to package open.
func TestFetchingAndUsingStayApart(t *testing.T) {
	providers := []string{"vaulttransit", "rangerkms", "awskms", "gcpkms", "azurekv"}
	names := []string{"vault-transit", "aws-kms", "ranger-kms", "gcp-kms", "azure-keyvault"}
	isProvider := func(path string) bool {
		for _, p := range providers {
			if path == module+"/kms/"+p || strings.HasPrefix(path, module+"/kms/"+p+"/") {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	err := filepath.WalkDir("..", func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && d.Name() != ".." {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		pkg := module + strings.TrimPrefix(filepath.ToSlash(filepath.Dir(file)), "..")
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			to, _ := strconv.Unquote(i.Path.Value)
			switch {
			case isProvider(pkg):
				seen[pkg] = true
				if strings.HasPrefix(to, module) && to != module+"/kms" && to != module+"/kms/internal/link" {
					t.Errorf("%s: a provider imports %s", file, to)
				}
			case isProvider(to) && pkg != module+"/kms/open":
				t.Errorf("%s: imports the provider %s; only kms/open may", file, to)
			}
		}
		if isProvider(pkg) {
			// Two providers in one process have two sets of settings (kms.Settings).
			ast.Inspect(f, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains([]string{"Getenv", "LookupEnv", "Environ", "UserHomeDir"}, s.Sel.Name) {
					t.Errorf("%s: a provider reads the environment itself (%s)", file, s.Sel.Name)
				}
				return true
			})
		}
		if pkg != module+"/kms/open" {
			ast.Inspect(f, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					for _, name := range names {
						if strings.Contains(lit.Value, name) {
							t.Errorf("%s: names the provider %s; only kms/open may", file, name)
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(providers) {
		t.Errorf("checked %d providers of %d", len(seen), len(providers))
	}
}
