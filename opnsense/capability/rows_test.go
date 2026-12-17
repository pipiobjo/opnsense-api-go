// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"reflect"
	"testing"
)

// TestRowsField: a list of objects (os-nginx) is checked member by member,
// because the firewall answers a bad one with HTTP 500 and no word about which;
// it is sent as the list itself and reads back equal.
func TestRowsField(t *testing.T) {
	f := &Field{Type: "TextField", ReadShape: "rows", Rows: &Rows{Items: "acl", Fields: map[string]*Field{
		"network": {Type: "TextField", Required: true},
		"action":  {Type: "OptionField", Options: []Option{{Value: "allow"}, {Value: "deny"}}},
	}}}
	good := []map[string]string{{"network": "192.0.2.0/24", "action": "allow"}}
	s, err := f.Encode(good)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.Body(s), good) {
		t.Errorf("sent %#v", f.Body(s))
	}
	back, err := f.Wire([]any{map[string]any{"network": "192.0.2.0/24", "action": "allow"}})
	if err != nil || !f.SameWire(s, back) {
		t.Errorf("read back %q, sent %q: %v", back, s, err)
	}
	if v, err := f.Decode(back); err != nil || !reflect.DeepEqual(v, good) {
		t.Errorf("decoded %#v: %v", v, err)
	}
	if empty, err := f.Wire([]any{}); err != nil || empty != "" {
		t.Errorf("an empty list: %q %v", empty, err)
	}
	for name, bad := range map[string]any{
		"a member is missing":     []map[string]string{{"network": "192.0.2.0/24"}},
		"a member it has not":     []map[string]string{{"network": "192.0.2.0/24", "action": "allow", "x": ""}},
		"a required one is empty": []map[string]string{{"network": "", "action": "allow"}},
		"no option":               []map[string]string{{"network": "192.0.2.0/24", "action": "maybe"}},
		"the second object":       append(good, map[string]string{}),
		"no list":                 5,
	} {
		if _, err := f.Encode(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := f.Wire("id-1,id-2"); err == nil {
		t.Error("ids in place of the objects are read as a list")
	}
}

// TestRangeWithDecimals: the limits of a number with decimals are compared as
// decimals, exactly; an integer field takes none.
func TestRangeWithDecimals(t *testing.T) {
	lo, hi := int64(0), int64(2)
	dec := &Field{Type: "NumericField", Limits: &Limits{Minimum: &lo, Maximum: &hi}}
	for s, ok := range map[string]bool{"1.5": true, "2": true, "2.0": true, "0": true, "2.0000000000000000001": false, "-0.1": false, "3": false, "x": false} {
		if _, err := dec.Encode(s); (err == nil) != ok {
			t.Errorf("%s: %v, want accepted %v", s, err, ok)
		}
	}
	if _, err := (&Field{Type: "IntegerField", Base: "IntegerField", Limits: dec.Limits}).Encode("1.5"); err == nil {
		t.Error("an integer field takes 1.5")
	}
}
