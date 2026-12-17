// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// readBack compares what was sent with what the firewall now returns.
// Not compared: write-only fields (never returned), volatile ones that are an
// input of the write (the data a certificate is issued with), and fields the
// endpoint may fill itself. Transformed fields (stored in another form by this
// endpoint) must at least not come back empty.
func (b *bound) readBack(ctx context.Context, id string, sent map[string]string, op *capability.Operation) error {
	obj, order, err := b.getObjectOrder(ctx, id)
	if err != nil {
		return fmt.Errorf("opnsense: %s: reading back after the write: %w", b.id, err)
	}
	var diffs []FieldDiff
	reads := b.reads()
	for _, name := range slices.Sorted(maps.Keys(sent)) {
		f := b.res.FieldFor(name, b.frag)
		if f.WriteOnly || f.Volatile || op.MayChange(name) {
			continue
		}
		if op != nil && op.Transforms(name) {
			// stored in another form: the value cannot be compared, but a
			// value sent must not come back empty
			raw, ok := lookup(obj, name)
			if !ok && b.api.Operations["get"] == nil {
				continue // a search row, which need not have it
			}
			if sent[name] != "" && (!ok || raw == nil || raw == "") {
				diffs = append(diffs, FieldDiff{Field: name, Sent: sent[name], Got: "", Cause: CauseTransformed})
			}
			continue
		}
		if f.EmptyFilled && sent[name] == "" {
			// the firewall chose the value: it must have one
			if raw, ok := lookup(obj, name); !ok || raw == nil || raw == "" {
				diffs = append(diffs, FieldDiff{Field: name, Sent: "", Got: "", Cause: CauseNotFilled})
			}
			continue
		}
		if reads.HasGap(capability.GapEmptyNotShown) && (sent[name] == "" || f.Kind() == capability.KindBool && sent[name] == "0") {
			continue // reads as null, or as a value from elsewhere
		}
		raw, ok := lookup(obj, name)
		got := "(missing)"
		if ok {
			if got, err = f.WireOrdered(raw, order[name]); err != nil {
				got = "(" + err.Error() + ")"
				ok = false
			}
		}
		if !ok || !f.SameWire(f.Stored(sent[name]), got) {
			d := FieldDiff{Field: name, Sent: sent[name], Got: got}
			switch {
			case f.CustomWrite():
				d.Cause = CauseCustomWrite
			case b.api.CustomSave():
				d.Cause = CauseCustomSave
			}
			diffs = append(diffs, d)
		}
	}
	if len(diffs) > 0 {
		e := &ErrNotApplied{Resource: b.id, ID: b.shown(id), Diffs: diffs}
		var hints []string
		if op.HasGap(capability.GapOverlayUnknown) {
			hints = append(hints, op.Path+" overwrites fields it does not declare (gap overlay-unknown)")
		}
		for _, d := range diffs {
			switch d.Cause {
			case CauseCustomWrite:
				hints = append(hints, d.Field+": its field type converts values on write (gap custom-write)")
			case CauseCustomSave:
				hints = append(hints, "the firewall stores "+b.id+" through its own code, which may change or drop values that do not apply to the rest of the entry (gap custom-save)")
			}
		}
		e.Hint = strings.Join(uniq(hints), "; ")
		return e
	}
	return nil
}
