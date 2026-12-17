// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A field with Rows holds a JSON list of objects (os-nginx). Its wire string
// in this package is that list as JSON text with sorted keys, so that two
// equal lists are equal strings.

// rowsText checks a list of objects and returns its wire string. The checks
// are the client's alone: the firewall answers a missing or bad member with
// HTTP 500 and no word about which.
func (f *Field) rowsText(rows []map[string]string) (string, error) {
	if len(rows) == 0 {
		if f.Required {
			return "", errors.New("a value is required")
		}
		return "", nil
	}
	for i, row := range rows {
		for _, k := range slices.Sorted(maps.Keys(f.Rows.Fields)) {
			v, ok := row[k]
			if !ok {
				return "", fmt.Errorf("object %d lacks %q; every member is needed, also an empty one", i+1, k)
			}
			if _, err := f.Rows.Fields[k].Encode(v); err != nil {
				return "", fmt.Errorf("object %d, %s: %w", i+1, k, err)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(row)) {
			if f.Rows.Fields[k] == nil {
				return "", fmt.Errorf("object %d has %q, which is no member of the list", i+1, k)
			}
		}
	}
	b, err := json.Marshal(rows)
	return string(b), err
}

// parseRows reads the wire string of a list of objects.
func parseRows(s string) ([]map[string]string, error) {
	if s == "" {
		return []map[string]string{}, nil
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil, errors.New("not a JSON list of objects with text members")
	}
	return rows, nil
}

// rowsWire turns a list of objects as the firewall returns it into the wire
// string.
func (f *Field) rowsWire(raw any) (string, error) {
	var list []any
	switch x := raw.(type) {
	case nil:
		return "", nil
	case string:
		if x == "" {
			return "", nil
		}
		return "", errors.New("the entries' ids instead of the objects")
	case []any:
		list = x
	default:
		return "", fmt.Errorf("unexpected value of type %T", raw)
	}
	if len(list) == 0 {
		return "", nil
	}
	rows := make([]map[string]string, len(list))
	for i, e := range list {
		obj, ok := e.(map[string]any)
		if !ok {
			return "", fmt.Errorf("object %d is none", i+1)
		}
		rows[i] = map[string]string{}
		for k, m := range f.Rows.Fields {
			s, err := m.Wire(obj[k])
			if err != nil {
				return "", fmt.Errorf("object %d, %s: %w", i+1, k, err)
			}
			rows[i][k] = s
		}
	}
	b, err := json.Marshal(rows)
	return string(b), err
}

// Body returns the wire string as a request carries it: the list itself for
// a field with Rows, else the string.
func (f *Field) Body(s string) any {
	if f.Rows == nil {
		return s
	}
	rows, err := parseRows(s)
	if err != nil {
		return s // not from Encode
	}
	return rows
}

// member returns the field "<list>[].<member>" of a resource, as the probes
// name it, or nil.
func (r *Resource) member(name, h string) *Field {
	list, member, ok := strings.Cut(name, "[].")
	if !ok {
		return nil
	}
	f := r.FieldFor(list, h)
	if f == nil || f.Rows == nil {
		return nil
	}
	return f.Rows.Fields[member]
}
