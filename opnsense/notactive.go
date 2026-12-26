// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// ErrNotActive: a value names an entry that is saved but not active yet.
// The entry's resource (Related) keeps writes until its apply endpoint runs
// (Info.Staged: the interface assignments), and the field offers only
// entries whose fields Needs, which that apply stores, pass its filter
// (monit's interface offers an assignment once its enable is stored). The
// firewall refuses the value until then: activate Related first
// (Entries.Apply, the provider's apply), then write.
type ErrNotActive struct {
	Resource, Field, Value string
	Related                string // the resource of the entry named
	Apply                  string // its apply endpoint
	Needs                  []string
}

func (e *ErrNotActive) Error() string {
	return fmt.Sprintf("opnsense: %s: %s names %s of %s, which is saved but not active: the firewall offers it only once %s stores %s; activate %s first",
		e.Resource, e.Field, e.Value, e.Related, e.Apply, strings.Join(e.Needs, ", "), e.Related)
}

// notActive: for field name and its value s (stored form) that the firewall
// does not offer, an ErrNotActive per element that names an existing entry
// of a staged resource and fails the field's relation with only the fields
// the entry's add stored, though it passes with all its values; nil when
// none does. Read errors leave the value to the caller's own error.
func (b *bound) notActive(ctx context.Context, name, s string) []error {
	f := b.res.FieldFor(name, b.frag)
	if f == nil || s == "" {
		return nil
	}
	vals := []string{s}
	if f.Kind() == capability.KindList {
		vals = strings.Split(s, f.Separator())
	}
	var out []error
	for _, v := range vals {
		if e := b.notActiveOne(ctx, name, f, v); e != nil {
			out = append(out, e)
		}
	}
	return out
}

func (b *bound) notActiveOne(ctx context.Context, name string, f *capability.Field, v string) *ErrNotActive {
	for _, r := range fieldInfo(name, f, nil, b.c.related).Relations {
		for _, id := range r.Resources {
			t, err := b.c.bind(id, "entries")
			if err != nil || t.api.Staged == nil || t.api.Staged.Unknown {
				continue
			}
			obj, _, err := t.exists(ctx, v, false)
			if err != nil {
				continue // not an entry of it, or not readable now
			}
			full, held := map[string]string{}, map[string]string{}
			for _, fl := range r.Filters {
				tf := t.res.FieldFor(fl.Field, t.frag)
				raw, ok := lookup(obj, fl.Field)
				if tf == nil || !ok {
					continue // a field the entry does not have: missing
				}
				w, err := tf.Wire(raw)
				if err != nil {
					return nil
				}
				full[fl.Field] = w
				if slices.Contains(t.api.Staged.AddStores, fl.Field) {
					held[fl.Field] = w
				}
			}
			if after, known := r.Admits(full); !after || !known {
				continue
			}
			if before, known := r.Admits(held); before || !known {
				continue
			}
			var needs []string
			for _, fl := range r.Filters {
				if _, stored := held[fl.Field]; stored {
					continue
				}
				if _, has := full[fl.Field]; !has {
					continue
				}
				if m, _ := fl.Match("0"); !m {
					needs = append(needs, fl.Field)
				}
			}
			return &ErrNotActive{Resource: b.id, Field: name, Value: v, Related: id, Apply: t.activation(), Needs: needs}
		}
	}
	return nil
}

// withNotActive adds to a refusal of the firewall (ErrValidation) an
// ErrNotActive for every value sent that names a saved entry not active
// yet: OPNsense's own message ("Option not in list") does not say why.
func (b *bound) withNotActive(ctx context.Context, err error, sent map[string]string) error {
	var ve *ErrValidation
	if !errors.As(err, &ve) {
		return err
	}
	var also []error
	for name := range ve.Fields {
		if f := b.res.FieldFor(name, b.frag); f != nil && f.OfferedOnly() {
			also = append(also, b.notActive(ctx, name, sent[name])...)
		}
	}
	if len(also) == 0 {
		return err
	}
	return errors.Join(append([]error{err}, also...)...)
}
