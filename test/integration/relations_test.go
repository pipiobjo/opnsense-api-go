// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// TestRelationFilters: the filters the data publishes for a relation
// (FieldInfo.Relations, Relation.Admits) agree with what the firewall
// offers for a field that takes only offered keys (FieldInfo.OfferedOnly;
// a text field that names aliases offers nothing): no entry Admits
// excludes is offered, and every entry it admits is offered. The entries
// are those of the resources that serve the related list, as Rows returns
// them; Firewall aliases exist on every firewall (bogons, sshlockout and
// the like), so the check always has entries to decide. Not decided, and
// counted in the log: an entry whose filters Go cannot evaluate, a list
// whose answer is not the configuration the offering field reads
// (Info.Staged: the assignments answer type6 where the configuration
// keeps the legacy ipaddrv6), a resource without a search, and an
// admitted entry the model computes instead of storing it (no UUID: the
// network alias of an interface) that is not offered: a field offers the
// entries of another model from that model's cache file
// (BaseModel::getCachedData), renewed when that model is saved or the
// filter reloaded, not when an interface is added.
func TestRelationFilters(t *testing.T) {
	c := client(t)
	ctx := context.Background()
	infos := map[string]opnsense.Info{}
	for _, in := range c.Resources() {
		infos[in.ID] = in
	}
	decided, undecided := 0, map[string]int{}
	for _, in := range c.Resources() {
		for name, fi := range in.Fields {
			if !fi.OfferedOnly || !slices.ContainsFunc(fi.Relations, func(r opnsense.Relation) bool { return len(r.Filters) > 0 }) {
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
					if infos[res].Staged != nil {
						undecided[res+": its answer is not the stored configuration"]++
						continue
					}
					rows, err := e.Rows(ctx)
					if no := (*opnsense.ErrNoOperation)(nil); errors.As(err, &no) {
						undecided[res+": no search"]++
						continue
					}
					if err != nil {
						t.Errorf("%s: rows: %v", res, err)
						continue
					}
					for _, row := range rows {
						pass, known := rel.Admits(stored(row.Values))
						if !known {
							undecided[res+": a filter without a Go form"]++
							continue
						}
						decided++
						if why := excluding(rel, stored(row.Values)); pass == (why != "") {
							t.Errorf("%s %s: Admits says %v, the filters one by one (Match) say %q", res, row.ID, pass, why)
						}
						switch {
						case offered[row.ID] && !pass:
							t.Errorf("%s %s: the firewall offers %s %s, which the filter %s excludes", in.ID, name, res, row.ID, excluding(rel, stored(row.Values)))
						case pass && !offered[row.ID] && !isUUID(row.ID):
							undecided[res+": an entry the model computes (no UUID), offered from the related model's cache"]++
						case pass && !offered[row.ID]:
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
	for _, why := range slices.Sorted(maps.Keys(undecided)) {
		t.Logf("not decided: %s (%d entries)", why, undecided[why])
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

// stored: the decoded values of a row as the firewall stores them, which a
// filter matches: lists joined by commas, booleans as 1 and 0.
func stored(v opnsense.Values) map[string]string {
	out := make(map[string]string, len(v))
	for k, x := range v {
		switch x := x.(type) {
		case nil:
			out[k] = ""
		case string:
			out[k] = x
		case []string:
			out[k] = strings.Join(x, ",")
		case bool:
			out[k] = map[bool]string{true: "1", false: "0"}[x]
		default:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

// excluding: the first filter of r that Go decides and the row fails, as
// "field /php/ (value)", with RelationFilter.Match one by one; "" when
// none does.
func excluding(r opnsense.Relation, row map[string]string) string {
	for _, f := range r.Filters {
		v, ok := row[f.Field]
		if !ok {
			v = "0"
		}
		if m, known := f.Match(v); known && !m {
			return fmt.Sprintf("%s %s (%q)", f.Field, f.PHP, v)
		}
	}
	return ""
}

// isUUID: id is an entry's UUID (8-4-4-4-12 hexadecimal digits).
func isUUID(id string) bool { return uuidRe.MatchString(id) }

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
