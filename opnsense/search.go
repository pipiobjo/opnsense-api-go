// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/internal/transport"
	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// searchRow is one row of a search answer: the entry's ID and its fields
// as the search returns them.
type searchRow struct {
	id  string
	raw map[string]any
}

// search returns all rows of the entry list in one request.
func (b *bound) search(ctx context.Context) ([]searchRow, error) {
	op, err := b.op("search")
	if err != nil {
		return nil, err
	}
	if op.Map {
		return b.searchMap(ctx, op)
	}
	var resp struct {
		Rows  []map[string]any `json:"rows"`
		Total *int             `json:"total"`
	}
	if hasMethod(op, "POST") && transport.IsSearch(op.Path) {
		err = b.c.t.Search(ctx, op.Path, &resp)
	} else {
		err = b.c.t.Get(ctx, op.Path, url.Values{"current": {"1"}, "rowCount": {"-1"}}, &resp)
	}
	if err != nil {
		return nil, err
	}
	idKey := "uuid"
	if op.Key != "" {
		idKey = op.Key
	}
	rows := make([]searchRow, 0, len(resp.Rows))
	for _, r := range resp.Rows {
		id, _ := r[idKey].(string)
		if b.checkID(id) != nil {
			return nil, fmt.Errorf("opnsense: %s: search returned a row without a valid id", b.id)
		}
		rows = append(rows, searchRow{id, r})
	}
	// fewer rows than the total: the answer was paged or cut, the list is
	// incomplete. More rows than the total is OPNsense's doing: the
	// firewall/d_nat search of 26.1 adds two anti-lockout rules
	// ("lockout_0", "lockout_1") that it does not count (ADR 0001).
	if resp.Total != nil && len(rows) < *resp.Total {
		return nil, &ErrIncompleteList{Resource: b.id, Got: len(rows), Total: *resp.Total}
	}
	return rows, nil
}

// searchMap reads a list that is answered as one object, whose keys are the
// values of the field op.Key; each key holds an entry, or the value of the one
// field op.MapField. PHP answers an empty object as [].
func (b *bound) searchMap(ctx context.Context, op *capability.Operation) ([]searchRow, error) {
	var resp any
	if err := b.c.t.Get(ctx, op.Path, nil, &resp); err != nil {
		return nil, err
	}
	if w := op.Wrapper; w != "" { // its own only: the one of the api is around an entry
		obj, _ := resp.(map[string]any)
		var ok bool
		if resp, ok = obj[w]; !ok {
			return nil, fmt.Errorf("opnsense: %s: key %q missing in the answer", b.id, w)
		}
	}
	if l, isList := resp.([]any); isList && len(l) == 0 {
		return nil, nil
	}
	all, ok := resp.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("opnsense: %s: the list is no object", b.id)
	}
	rows := make([]searchRow, 0, len(all))
	for _, id := range slices.Sorted(maps.Keys(all)) {
		if b.checkID(id) != nil {
			return nil, fmt.Errorf("opnsense: %s: the list has a key that cannot be used", b.id)
		}
		raw := map[string]any{op.MapField: all[id]}
		if op.MapField == "" {
			entry, ok := all[id].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("opnsense: %s: an entry of the list is no object", b.id)
			}
			raw = maps.Clone(entry)
		}
		raw[op.Key] = id
		rows = append(rows, searchRow{id, raw})
	}
	return rows, nil
}

// rowOf finds an entry in the rows of a search.
func rowOf(rows []searchRow, id string) (searchRow, bool) {
	i := slices.IndexFunc(rows, func(r searchRow) bool { return r.id == id })
	if i < 0 {
		return searchRow{}, false
	}
	return rows[i], true
}

// object is the row as a get would nest it.
func (r searchRow) object() map[string]any {
	out := map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(r.raw)) {
		if strings.HasPrefix(k, "%") || setPath(out, k, r.raw[k]) != nil {
			continue
		}
	}
	return out
}

// field returns a field of a search row. OPNsense's search flattens an
// entry to dotted keys ("general.enabled"); a search of its own may nest.
// Keys starting with "%" are display texts and never match a field name.
func (r searchRow) field(name string) (any, bool) {
	if v, ok := r.raw[name]; ok {
		return v, true
	}
	return lookup(r.raw, name)
}

// transformed: the add or set operation stores the field in another form
// than sent (base64, for example).
func (b *bound) transformed(name string) bool {
	for _, op := range []string{"add", "set"} {
		if o := b.api.Operations[op]; o != nil && o.Transforms(name) {
			return true
		}
	}
	return false
}

// searchShows: a search row shows the field as get does. The search
// returns the stored value; get differs for a transformed field (the
// controller converts it back, as os-nginx error pages on 26.7.9) and for
// a field type with its own read code that renders a string
// (custom-read-shape: JsonAuditField shows "" on get but its JSON in the
// search). Option and relation fields (read shape "select") render the
// same value as a map, which decoding turns back into the stored value. A list
// of objects (os-nginx) shows as the ids they are stored under.
func (b *bound) searchShows(name string) bool {
	f := b.res.FieldFor(name, b.frag)
	if f == nil || b.transformed(name) {
		return false
	}
	return f.Rows == nil && (!f.CustomReadShape() || f.ReadShape == "select")
}

// decodeRow decodes the fields of a search row that it shows as get does;
// problems go to bad, keyed "<id> <field>".
func (b *bound) decodeRow(r searchRow, bad map[string]string) Values {
	out, problems := b.decodeWith(func(name string) (any, bool) {
		if !b.searchShows(name) {
			return nil, false
		}
		return r.field(name)
	}, nil)
	for f, p := range problems {
		bad[b.shown(r.id)+" "+f] = p
	}
	return out
}

// matches: every wanted wire value equals the entry's. A field the search
// row lacks is read from the entry itself.
func (b *bound) matches(ctx context.Context, r searchRow, want map[string]string) (bool, error) {
	var obj map[string]any
	var order map[string][]string
	for name, s := range want {
		raw, ok := r.field(name)
		var keys []string
		if !ok || !b.searchShows(name) {
			if obj == nil {
				var err error
				obj, order, err = b.getObjectOrder(ctx, r.id)
				if errors.Is(err, ErrNotFound) {
					// a row that is no stored entry: 26.1's firewall/d_nat
					// search adds anti-lockout rules ("lockout_0") get
					// does not know
					return false, nil
				}
				if err != nil {
					return false, fmt.Errorf("opnsense: %s %s: reading a field the search does not show: %w", b.id, b.shown(r.id), err)
				}
			}
			if raw, ok = lookup(obj, name); !ok {
				return false, nil
			}
			keys = order[name]
		}
		f := b.res.FieldFor(name, b.frag)
		got, err := f.WireOrdered(raw, keys)
		if err != nil {
			return false, &ErrDecode{Resource: b.id, Fields: map[string]string{b.shown(r.id) + " " + name: err.Error()}}
		}
		if !f.SameWire(s, got) {
			return false, nil
		}
	}
	return true, nil
}
