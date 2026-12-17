// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// requires checks what has to be true before an operation (Operation.Requires):
// the firewall's own refusal often does not say it ("service_not_enabled"). body
// holds what is about to be sent, obj the entry as it is (nil for an add). What
// cannot be read is left to the firewall.
func (b *bound) requires(ctx context.Context, op *capability.Operation, name, id string, body, obj map[string]any) error {
	own := func(field string) string {
		f := b.res.FieldFor(field, b.frag)
		for _, m := range []map[string]any{body, obj} {
			if raw, ok := lookup(m, field); ok && f != nil {
				if s, err := f.Wire(raw); err == nil {
					return s
				}
			}
		}
		return ""
	}
	for _, c := range op.Requires {
		want := c.Value
		if c.Holds != "" {
			if want = own(c.Holds); want == "" {
				continue // about a value the entry does not have
			}
		}
		e := &ErrRequires{Resource: b.id, Operation: name, ID: b.shown(id), In: c.Resource, Field: c.Field, Want: want, Listed: c.Holds != ""}
		if c.Resource == "" {
			if own(c.Field) != want {
				return e
			}
			continue
		}
		if strings.Contains(c.Resource, "#") {
			l, err := b.c.Entries(c.Resource)
			if err != nil {
				continue
			}
			match := Values{c.Field: want}
			if c.Match != "" {
				match[c.Match] = own(c.Match)
			}
			if found, err := l.Find(ctx, match); err == nil && len(found) == 0 {
				return e
			}
			continue
		}
		s, err := b.c.bind(c.Resource, "settings")
		if err != nil {
			continue
		}
		now, order, err := s.getObjectOrder(ctx, "")
		f := s.res.FieldFor(c.Field, s.frag)
		if err != nil || f == nil {
			continue
		}
		raw, _ := lookup(now, c.Field)
		got, err := f.WireOrdered(raw, order[c.Field])
		if err != nil || got == want || c.Holds != "" && slices.Contains(strings.Split(got, f.Separator()), want) {
			continue
		}
		return e
	}
	return nil
}
