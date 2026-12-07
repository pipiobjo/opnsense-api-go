// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// TestRelationFilters: the filters the data publishes for a relation
// (FieldInfo.Relations, RelationFilter.Match) agree with what the firewall
// offers: every entry it offers passes each filter Go can decide, and when
// Go can decide all of them, every entry that passes is offered. The
// entries are those of the resources that serve the related list, as Rows
// returns them; Firewall aliases exist on every firewall (bogons,
// sshlockout and the like), so the check always has entries to decide.
func TestRelationFilters(t *testing.T) {
	c := client(t)
	ctx := context.Background()
	decided := 0
	for _, in := range c.Resources() {
		for name, fi := range in.Fields {
			if !slices.ContainsFunc(fi.Relations, func(r opnsense.Relation) bool { return len(r.Filters) > 0 }) {
				continue
			}
			offered, err := offeredKeys(ctx, c, in, name)
			if err != nil {
				t.Errorf("%s %s: %v", in.ID, name, err)
				continue
			}
			for _, rel := range fi.Relations {
				if len(rel.Filters) == 0 {
					continue
				}
				for _, res := range rel.Resources {
					e, err := c.Entries(res)
					if err != nil {
						continue // the serving plugin is not on this firewall
					}
					rows, err := e.Rows(ctx)
					if err != nil {
						t.Errorf("%s: rows: %v", res, err)
						continue
					}
					for _, row := range rows {
						pass, all, why := passes(rel.Filters, row.Values)
						decided++
						switch {
						case offered[row.ID] && !pass:
							t.Errorf("%s %s: the firewall offers %s %s, which the filter %s excludes", in.ID, name, res, row.ID, why)
						case all && pass && !offered[row.ID]:
							t.Errorf("%s %s: %s %s passes every filter but is not offered", in.ID, name, res, row.ID)
						}
					}
				}
			}
		}
	}
	if decided == 0 {
		t.Fatal("no related entry was checked against a filter: the test checks nothing")
	}
	t.Logf("%d related entries checked against the filters of their relation", decided)
}

// offeredKeys: the keys the firewall offers for field name of the
// resource (from the template of a new entry, or the settings).
func offeredKeys(ctx context.Context, c *opnsense.Client, in opnsense.Info, name string) (map[string]bool, error) {
	var opts []opnsense.Option
	var err error
	if in.Kind == "entries" {
		var e *opnsense.Entries
		if e, err = c.Entries(in.ID); err == nil {
			opts, err = e.OfferedOptions(ctx, name)
		}
	} else {
		var s *opnsense.Settings
		if s, err = c.Settings(in.ID); err == nil {
			opts, err = s.OfferedOptions(ctx, name)
		}
	}
	out := map[string]bool{}
	for _, o := range opts {
		out[o.Value] = true
	}
	return out, err
}

// passes: whether an entry passes each filter Go can decide (a field the
// row lacks counts as empty, as PHP reads a missing node), whether Go
// could decide all of them, and the first that excludes it.
func passes(filters []opnsense.RelationFilter, v opnsense.Values) (pass, all bool, why string) {
	pass, all = true, true
	for _, f := range filters {
		m, known := f.Match(wire(v[f.Field]))
		if !known {
			all = false
			continue
		}
		if !m && pass {
			pass, why = false, f.Field+" "+f.PHP
		}
	}
	return pass, all, why
}

// wire is a decoded value as the firewall stores it, which a filter
// matches: lists joined by commas, booleans as 1 and 0.
func wire(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []string:
		return strings.Join(x, ",")
	case bool:
		if x {
			return "1"
		}
		return "0"
	}
	return fmt.Sprint(v)
}
