// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// How a request is made from an operation of the capability data: which values
// it takes (encode), what has to go with them (complete), and where the entry's
// id and the object are put (request).

// encode checks and encodes values: nested request body and the sent wire
// value per field (for the read-back).
// Required fields are not checked here: the model's "required" is not
// reliable for add (controllers fill some of them, e.g. the traffic shaper
// pipe number), and the firewall reports a missing value as ErrValidation.
func (b *bound) encode(v Values, op *capability.Operation) (map[string]any, map[string]string, error) {
	body := map[string]any{}
	sent := map[string]string{}
	problems := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(v)) {
		f := b.res.FieldFor(name, b.frag)
		if f == nil {
			return nil, nil, &ErrFieldNotAvailable{Resource: b.id, Field: name, Package: b.pkg, Have: b.version,
				AvailableIn: b.c.versions(b.pkg, b.fieldFragments(name))}
		}
		if why := refused(name, f, op); why != "" {
			problems[name] = why
			continue
		}
		s, err := f.Encode(v[name])
		if err != nil {
			problems[name] = err.Error()
			continue
		}
		if err := setPath(body, name, f.Body(s)); err != nil {
			problems[name] = err.Error()
			continue
		}
		sent[name] = s
	}
	if len(problems) > 0 {
		return nil, nil, &ErrInvalid{Resource: b.id, Problems: problems}
	}
	return body, sent, nil
}

// refused: why the operation takes no value for the field, "" if it does.
func refused(name string, f *capability.Field, op *capability.Operation) string {
	switch {
	case f.ServerSet:
		return "set by the firewall; it cannot be written"
	case f.Unmanaged():
		return "not stored by the firewall (volatile); it cannot be managed"
	case name == op.Key:
		return "names the entry, which belongs to the firewall; it cannot be changed"
	case op.Section != "" && !strings.HasPrefix(name, op.Section+"."):
		return op.Path + " takes the section " + op.Section + " only"
	}
	if how, ok := op.Overwrites(name); ok {
		return how + "; a value sent would be overwritten"
	}
	return ""
}

// complete adds to a change of an existing object what the operation wants with
// every change: the stored value of the fields in Needs (without it the
// firewall loses them, a WireGuard peer its instances, and answers "saved"),
// and the values in Sends. It refuses to clear a field that keeps its value when
// an empty one is sent. obj and order are the object as just read.
func (b *bound) complete(body map[string]any, sent map[string]string, op *capability.Operation, obj map[string]any, order map[string][]string) error {
	problems := map[string]string{}
	for name, s := range sent {
		f := b.res.FieldFor(name, b.frag)
		if s != "" || !f.EmptyIgnored {
			continue
		}
		raw, shown := lookup(obj, name)
		if cur, err := f.WireOrdered(raw, order[name]); f.WriteOnly || !shown || err != nil || cur != "" {
			problems[name] = "cannot be cleared: the firewall keeps the stored value when an empty one is sent"
		}
	}
	for _, name := range op.Needs {
		if _, ok := sent[name]; ok {
			continue
		}
		f := b.res.FieldFor(name, b.frag)
		raw, ok := lookup(obj, name)
		if !ok || f != nil && f.WriteOnly {
			problems[name] = "must go with every change, and the firewall does not show the stored value; give it"
			continue
		}
		if f == nil { // a key the endpoint adds to its answer and wants back
			s, isText := raw.(string)
			if !isText {
				problems[name] = "must go with every change, and is no text in the firewall's answer"
			} else if err := setPath(body, name, s); err != nil {
				problems[name] = err.Error()
			}
			continue
		}
		s, err := f.WireOrdered(raw, order[name])
		if err == nil {
			err = setPath(body, name, f.Body(s))
		}
		if err != nil {
			problems[name] = err.Error()
			continue
		}
		sent[name] = s // the read-back shows that it stayed
	}
	for name, s := range op.Sends {
		if _, ok := sent[name]; !ok {
			if err := setPath(body, name, s); err != nil {
				problems[name] = err.Error()
			}
		}
	}
	if len(problems) > 0 {
		return &ErrInvalid{Resource: b.id, Problems: problems}
	}
	return nil
}

// join puts the joined values in place of their fields (Operation.Joins).
func join(op *capability.Operation, obj map[string]any) map[string]any {
	if len(op.Joins) == 0 {
		return obj
	}
	out := maps.Clone(obj)
	for _, j := range op.Joins {
		parts, sent := make([]string, len(j.Fields)), false
		for i, f := range j.Fields {
			s, ok := obj[f].(string)
			parts[i], sent = s, sent || ok
			delete(out, f)
		}
		switch {
		case !sent:
		case strings.Join(parts, "") == "":
			out[j.Key] = ""
		default:
			out[j.Key] = strings.Join(parts, j.Separator)
		}
	}
	return out
}

// split puts the fields in place of their joined value.
func split(op *capability.Operation, obj map[string]any) map[string]any {
	if op == nil || len(op.Joins) == 0 || obj == nil {
		return obj
	}
	out := maps.Clone(obj)
	for _, j := range op.Joins {
		s, ok := obj[j.Key].(string)
		if !ok {
			continue
		}
		delete(out, j.Key)
		parts := strings.SplitN(s, j.Separator, len(j.Fields))
		for i, f := range j.Fields {
			out[f] = ""
			if i < len(parts) {
				out[f] = parts[i]
			}
		}
	}
	return out
}

// request puts the entry's id and the object where the operation wants them
// and returns the path and the body.
func (b *bound) request(op *capability.Operation, id string, obj map[string]any) (string, map[string]any) {
	path := op.Path
	obj = join(op, obj)
	var body any = obj
	switch {
	case op.Map:
		if op.MapField != "" {
			body = obj[op.MapField]
		}
		body = map[string]any{id: body}
	case op.IDField != "" && id != "":
		with := maps.Clone(obj)
		with[op.IDField] = id
		body = with
	case id != "":
		path = b.path(op, id)
	}
	if w := b.wrapper(op); w != "" {
		body = map[string]any{w: body}
	}
	if op.Outer != "" {
		body = map[string]any{op.Outer: body}
	}
	m, _ := body.(map[string]any)
	return path, m
}

func (b *bound) wrapper(op *capability.Operation) string {
	if op.Wrapper != "" {
		return op.Wrapper
	}
	return b.api.Wrapper
}

// path appends already checked segments (checkID, "0"/"1"), escaped where a key
// of the firewall's own needs it; the transport checks the result again.
func (b *bound) path(op *capability.Operation, args ...string) string {
	esc := make([]string, len(args))
	for i, a := range args {
		esc[i] = url.PathEscape(a)
	}
	return op.Path + "/" + strings.Join(esc, "/")
}

// checkID checks an entry's id before it goes into a path or body.
func (b *bound) checkID(id string) error {
	if b.api.Keyed() == "" {
		return checkID(id)
	}
	if id == "" || len(id) > 255 || id == "." || id == ".." || !utf8.ValidString(id) ||
		strings.ContainsFunc(id, func(r rune) bool { return r < ' ' || r == 0x7f || r == '/' || r == '\\' }) {
		return fmt.Errorf("%w: %q", ErrBadID, id)
	}
	return nil
}

// shown is the id as error texts may show it: an API key's id is made from the
// key itself.
func (b *bound) shown(id string) string {
	if id != "" && b.res.Issues() {
		return hiddenID
	}
	return id
}

const hiddenID = "(id not shown)"

// fieldFragments: fragments in which the resource has this field.
func (b *bound) fieldFragments(name string) []string {
	var out []string
	for _, h := range b.res.In {
		if b.res.FieldFor(name, h) != nil {
			out = append(out, h)
		}
	}
	return out
}

func setPath(m map[string]any, path string, value any) error {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p]
		if !ok {
			child := map[string]any{}
			m[p] = child
			m = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is a field, not a container", p)
		}
		m = child
	}
	if _, ok := m[parts[len(parts)-1]].(map[string]any); ok {
		return fmt.Errorf("%s is a container, not a field", path)
	}
	m[parts[len(parts)-1]] = value
	return nil
}

func lookup(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = obj[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// unchangedRows leaves a list of objects out of the body of a set when it
// equals the stored one. A set without the field keeps the objects; one
// with it replaces all of them, and where the set has the gap rows-left
// the replaced ones stay stored for good. sent keeps the value, so the
// read-back shows that it stayed.
func (b *bound) unchangedRows(body map[string]any, sent map[string]string, obj map[string]any, order map[string][]string) {
	for name, s := range sent {
		f := b.res.FieldFor(name, b.frag)
		if f == nil || f.Rows == nil {
			continue
		}
		raw, shown := lookup(obj, name)
		if cur, err := f.WireOrdered(raw, order[name]); shown && err == nil && cur == s {
			deletePath(body, name)
		}
	}
}

func deletePath(m map[string]any, path string) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		child, ok := m[p].(map[string]any)
		if !ok {
			return
		}
		m = child
	}
	delete(m, parts[len(parts)-1])
}
