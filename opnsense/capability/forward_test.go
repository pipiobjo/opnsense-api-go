// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// futureData copies testdata/catalog to a temporary directory and lets
// edit change the decoded catalog.json and os-frr document before they are
// written back: newer data of the same format, as a later spec may publish.
func futureData(t *testing.T, edit func(cat, frr map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	read := func(name string) map[string]any {
		b, err := os.ReadFile(filepath.Join("testdata/catalog", name))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	cat, frr := read("catalog.json"), read("capabilities/os-frr.json")
	edit(cat, frr)
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("catalog.json", cat)
	write("capabilities/os-frr.json", frr)
	core, err := os.ReadFile("testdata/catalog/capabilities/opnsense.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capabilities/opnsense.json"), core, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func obj(v any) map[string]any { return v.(map[string]any) }

const futureRes, futureField = "quagga/ospfsettings", "routerid"

// Format 1 promises a reader that newer data of the same format keeps it
// correct (spec docs/capabilities.md, Compatibility rules, "Lists of
// values"): unknown keys are ignored, a value it does not know in an open
// list is treated as the table says, and a closed list never gains one.
// The data here carries one of each, as a later spec may publish.
func TestFormat1ReaderToleratesAdditions(t *testing.T) {
	dir := futureData(t, func(cat, frr map[string]any) {
		cat["x_future"] = map[string]any{"a": 1}
		obj(cat["releases"].([]any)[0])["status"] = "x-future-status"
		frr["x_future"] = true
		res := obj(obj(frr["resources"])[futureRes])
		res["x_future"] = true
		api := obj(res["api"].([]any)[0])
		ops := obj(api["operations"])
		ops["x-future-op"] = map[string]any{"path": "/api/quagga/ospfsettings/future", "methods": []any{"POST"}}
		obj(ops["get"])["source"] = "x-future-source"
		for _, v := range obj(res["verified"]) {
			obj(v)["steps"] = append(obj(v)["steps"].([]any), "x-future-step")
			obj(v)["write"] = "x-future-status"
		}
		for _, v := range obj(res["fields"])[futureField].([]any) {
			f := obj(v)
			f["x_future"] = true
			f["read_shape"] = "x-future-shape"
			f["gaps"] = append(asList(f["gaps"]), "x-future-gap")
			f["limits"] = map[string]any{"format": map[string]any{"kind": "x-future-kind"}}
		}
	})
	s, err := Load(os.DirFS(dir))
	if err != nil {
		t.Fatalf("format-1 data with additions refused: %v", err)
	}
	res := s.Docs["os-frr"].Resources[futureRes]
	if len(res.Fields[futureField]) == 0 || len(res.Verified) == 0 {
		t.Fatalf("test data: %s has no field %s or no results; the checks below would prove nothing", futureRes, futureField)
	}
	for _, f := range res.Fields[futureField] {
		// an unknown format: the firewall checks the value
		if _, err := f.Encode("not checked here!"); err != nil {
			t.Errorf("unknown limits.format.kind refused a value: %v", err)
		}
		// control: the same field with a format this client knows checks it
		known := f.Clone()
		known.Limits.Format.Kind = FormatHostname
		if _, err := known.Encode("not a host!"); err == nil {
			t.Error("control: a known format did not check the value; the case above proves nothing")
		}
	}
	for _, v := range res.Verified {
		if v.Write == StatusOK {
			t.Error("an unknown status was read as ok")
		}
	}
}

// A closed list never gains a value in format 1: a resource kind the
// client does not know is refused, not guessed.
func TestFormat1ReaderRefusesClosedListValue(t *testing.T) {
	dir := futureData(t, func(_, frr map[string]any) {
		obj(obj(frr["resources"])[futureRes])["kind"] = "x-future-kind"
	})
	_, err := Load(os.DirFS(dir))
	if err == nil || !strings.Contains(err.Error(), `unknown kind "x-future-kind"`) {
		t.Fatalf("unknown resource kind: got %v", err)
	}
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}
