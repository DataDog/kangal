// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package types

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSONLine(t *testing.T) {
	r := NewRecord("x", map[string]any{"k": "v"})
	b, err := r.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if m["module"].(string) != "x" {
		t.Fatalf("bad module: %v", m["module"])
	}
}

// A record that is not a debug log record has no top-level level or message,
// also when its data has keys with these names.
func TestJSONLineOmitsEmptyLogFields(t *testing.T) {
	r := NewRecord("unified_logs", map[string]any{"level": "error", "message": "from the artifact"})
	b, err := r.JSONLine()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	for _, key := range []string{"level", "message"} {
		if v, ok := m[key]; ok {
			t.Errorf("top-level %s = %v, want no field", key, v)
		}
	}
	data, _ := m["data"].(map[string]any)
	if data["level"] != "error" || data["message"] != "from the artifact" {
		t.Errorf("data = %v, want the artifact fields unchanged", data)
	}
}

// Only the debug log sets LogLevel and LogMessage, and only the chunk header
// shortens them. The check matches the field names in any non-test code. A module that sets them would change the top-level shape of
// its records and the status that log tools show.
func TestOnlyTheDebugLogUsesLogFields(t *testing.T) {
	allowed := map[string]bool{
		filepath.Join("internal", "cli", "debuglog.go"):         true,
		filepath.Join("internal", "output", "record_chunks.go"): true,
		filepath.Join("internal", "types", "record.go"):         true,
		filepath.Join("internal", "types", "record_json.go"):    true,
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || allowed[rel] {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			var name *ast.Ident
			switch n := n.(type) {
			case *ast.SelectorExpr:
				name = n.Sel
			case *ast.KeyValueExpr:
				name, _ = n.Key.(*ast.Ident)
			}
			if name != nil && (name.Name == "LogLevel" || name.Name == "LogMessage") {
				t.Errorf("%s uses Record.%s; only the debug log and the chunk header use it", rel, name.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
