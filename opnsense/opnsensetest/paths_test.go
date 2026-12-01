// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsensetest

import (
	"reflect"
	"testing"
)

// TestNestedPaths: dotted field paths become nested objects in a get
// answer, and a nested request body becomes dotted paths again (settings
// models such as unbound's general.enabled).
func TestNestedPaths(t *testing.T) {
	obj := map[string]any{}
	setPath(obj, "general.enabled", "1")
	setPath(obj, "general.port", "53")
	setPath(obj, "top", "x")
	want := map[string]any{"general": map[string]any{"enabled": "1", "port": "53"}, "top": "x"}
	if !reflect.DeepEqual(obj, want) {
		t.Errorf("setPath: %v", obj)
	}
	flat := map[string]string{}
	flatten("", map[string]any{"general": map[string]any{"enabled": "1", "port": float64(53)}, "top": nil}, flat)
	if !reflect.DeepEqual(flat, map[string]string{"general.enabled": "1", "general.port": "53", "top": ""}) {
		t.Errorf("flatten: %v", flat)
	}
	if got := split("a,b", ","); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("split: %v", got)
	}
	if split("", ",") != nil || !reflect.DeepEqual(split("a,b", ""), []string{"a,b"}) {
		t.Error("split of empty or without separator")
	}
}
