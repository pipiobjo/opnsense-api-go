// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Adds of their own form: entries the firewall issues (API keys), and adds that
// would overwrite another entry.

// later: an add without a body (Operation.Takes) takes only the values its path
// has room for. A field it computes and the set takes is given its value by an
// update afterwards (the description of an API key).
func (b *bound) later(v Values, op *capability.Operation) (now, later Values) {
	if len(op.Takes) == 0 {
		return v, nil
	}
	now, later = Values{}, Values{}
	set := b.api.Operations["set"]
	for name, x := range v {
		_, byAdd := op.Overwrites(name)
		if byAdd && set != nil {
			if _, bySet := set.Overwrites(name); !bySet {
				later[name] = x
				continue
			}
		}
		now[name] = x
	}
	return now, later
}

// filled adds to a new entry what has to be in the request: the required fields the
// firewall fills when they are empty (Field.EmptyFilled), and the default of those its
// code reads from the request (Operation.Needs), which it does not see otherwise.
func (b *bound) filled(v Values, op *capability.Operation) Values {
	out := v
	for name, f := range b.res.FieldsFor(b.frag) {
		needed := slices.Contains(op.Needs, name) && f.Default != nil
		if _, given := v[name]; given || !needed && (!f.Required || !f.EmptyFilled) || refused(name, f, op) != "" || len(op.Takes) > 0 {
			continue
		}
		if len(out) == len(v) {
			out = maps.Clone(v)
			if out == nil {
				out = Values{}
			}
		}
		if out[name] = ""; needed {
			out[name] = *f.Default
		}
	}
	return out
}

// named is the field a message of the firewall about key means: the first one
// that is joined in it, or key itself.
func (b *bound) named(op, key string) string {
	if o := b.api.Operations[op]; o != nil {
		for _, j := range o.Joins {
			if j.Key == key {
				return j.Fields[0]
			}
		}
	}
	return key
}

// checkLater checks the values of the update after an add before the add is
// sent: an entry must not be made when its update cannot work.
func (b *bound) checkLater(later Values) error {
	if len(later) == 0 {
		return nil
	}
	op, err := b.op("set")
	if err != nil {
		return err
	}
	_, _, err = b.encode(later, op)
	return err
}

// takes builds the path of an add without a body from its values.
func (b *bound) takes(op *capability.Operation, sent map[string]string) (string, error) {
	problems := map[string]string{}
	path := op.Path
	for _, name := range op.Takes {
		s := sent[name]
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
			problems[name] = "is part of the path of the request: it must not be empty or have a slash"
		}
		path += "/" + url.PathEscape(s)
	}
	for name := range sent {
		if !slices.Contains(op.Takes, name) {
			problems[name] = "not taken by " + op.Path
		}
	}
	if len(problems) > 0 {
		return "", &ErrInvalid{Resource: b.id, Problems: problems}
	}
	return path, nil
}

// replaces refuses an add that would silently update the entry that has the same
// value of the field op.Replaces.
func (b *bound) replaces(op *capability.Operation, rows []searchRow, sent map[string]string) error {
	if op.Replaces == "" {
		return nil
	}
	for _, r := range rows {
		if raw, ok := r.field(op.Replaces); ok && fmt.Sprint(raw) == sent[op.Replaces] {
			return &ErrExists{Resource: b.id, ID: b.shown(r.id), Field: op.Replaces}
		}
	}
	return nil
}

// issued: the values of the answer that nothing shows again.
func issued(op *capability.Operation, resp map[string]any) map[string]string {
	if len(op.Once) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, k := range slices.Concat(op.Once, op.Returns) {
		if s, ok := resp[k].(string); ok {
			out[k] = s
		}
	}
	return out
}

// newEntry finds the entry an add made: the one that has the values the answer
// returned, or the only one that was not listed before; "" if that is not one.
func newEntry(op *capability.Operation, before, after []searchRow, resp map[string]any) string {
	known := make(map[string]bool, len(before))
	for _, r := range before {
		known[r.id] = true
	}
	fresh := slices.DeleteFunc(slices.Clone(after), func(r searchRow) bool { return known[r.id] })
	if len(fresh) > 1 && len(op.Returns) > 0 {
		fresh = slices.DeleteFunc(fresh, func(r searchRow) bool {
			return slices.ContainsFunc(op.Returns, func(k string) bool {
				want, answered := resp[k]
				got, shown := r.field(k)
				return answered && shown && fmt.Sprint(got) != fmt.Sprint(want)
			})
		})
	}
	if len(fresh) != 1 {
		return ""
	}
	return fresh[0].id
}

// hidden: the id the transport leaves out of its log and errors, "" for none.
func (b *bound) hidden(id string) string {
	if b.res.Issues() {
		return id
	}
	return ""
}

// keepsEmpty: an empty value is sent for a field that ignores it.
func (b *bound) keepsEmpty(sent map[string]string) bool {
	for name := range maps.Keys(sent) {
		if f := b.res.FieldFor(name, b.frag); sent[name] == "" && f.EmptyIgnored {
			return true
		}
	}
	return false
}
