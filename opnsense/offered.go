// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// OfferedOptions returns the options the firewall offers for a field of a
// new entry, read from its empty-entry template: the static options and
// those it fills in at runtime (certificates, interfaces, aliases, other
// entries), which the capability data cannot list (FieldInfo.Options holds
// only the static ones). Use it to pick or check a reference before Add.
func (e *Entries) OfferedOptions(ctx context.Context, name string) ([]Option, error) {
	return e.b.offered(ctx, name)
}

// OfferedOptions returns the options the firewall offers for a settings
// field now (see Entries.OfferedOptions).
func (s *Settings) OfferedOptions(ctx context.Context, name string) ([]Option, error) {
	return s.b.offered(ctx, name)
}

func (b *bound) offered(ctx context.Context, name string) ([]Option, error) {
	if b.res.FieldFor(name, b.frag) == nil {
		return nil, &ErrFieldNotAvailable{Resource: b.id, Field: name, Package: b.pkg, Have: b.version,
			AvailableIn: b.c.versions(b.pkg, b.fieldFragments(name))}
	}
	obj, err := b.template(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := b.offeredIn(obj, name)
	if err != nil {
		return nil, err
	}
	out := make([]Option, len(opts))
	for i, o := range opts {
		out[i] = Option{Value: o.Value, Label: o.Label}
	}
	return out, nil
}

// template reads the settings, or the template of a new entry (the get
// without an id, Operation.Template; some lists have none).
func (b *bound) template(ctx context.Context) (map[string]any, error) {
	if b.res.Kind == "entries" {
		if op, err := b.op("get"); err != nil {
			return nil, err
		} else if !op.Template() {
			return nil, fmt.Errorf("opnsense: %s: the firewall offers no template of a new entry", b.id)
		}
	}
	return b.getObject(ctx, "")
}

// offeredIn: the options of field name in a template.
func (b *bound) offeredIn(obj map[string]any, name string) ([]capability.Option, error) {
	raw, ok := lookup(obj, name)
	if !ok {
		return nil, fmt.Errorf("opnsense: %s: field %q missing in the answer", b.id, name)
	}
	opts, err := capability.Offered(raw)
	if err != nil {
		return nil, fmt.Errorf("opnsense: %s: field %q: %w", b.id, name, err)
	}
	return opts, nil
}

// checkOffered checks the values of fields that accept only keys the
// firewall offers (FieldInfo.OfferedOnly) against one read of the template.
// Values that do not encode are left to Check.
func (b *bound) checkOffered(ctx context.Context, v Values) error {
	var names []string
	for name := range v {
		if f := b.res.FieldFor(name, b.frag); f != nil && f.OfferedOnly() {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	obj, err := b.template(ctx)
	if err != nil {
		return err
	}
	problems := map[string]string{}
	var inactive []error
	for _, name := range names {
		f := b.res.FieldFor(name, b.frag)
		s, err := f.Encode(v[name])
		if err != nil || s == "" {
			continue
		}
		opts, err := b.offeredIn(obj, name)
		if err != nil {
			return err
		}
		keys := make([]string, 0, len(opts))
		for _, o := range opts {
			if o.Value != "" {
				keys = append(keys, o.Value)
			}
		}
		if err := f.CheckOffered(s, keys); err != nil {
			// a saved entry that is not active yet: say so instead
			if na := b.notActive(ctx, name, s); len(na) > 0 {
				inactive = append(inactive, na...)
			} else {
				problems[name] = err.Error()
			}
		}
	}
	if len(problems) > 0 {
		inactive = append([]error{&ErrInvalid{Resource: b.id, Problems: problems}}, inactive...)
	}
	return errors.Join(inactive...)
}
