// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// FieldInfo describes one field of a resource in the firewall's version:
// what a consumer needs to model it (a provider schema, a form), as a value
// that is safe to keep and change. It is derived from the capability data.
type FieldInfo struct {
	Name string // field path, e.g. "hostname" or "general.enabled"
	Type string // OPNsense field type, e.g. "HostnameField"
	Kind capability.Kind
	// Multiple: a list field (Values carry []string).
	Multiple bool
	// Required: the model marks the field as required. The firewall may
	// fill some required fields itself on add.
	Required bool
	// EmptyFilled: left out or empty, the firewall stores a value of its
	// own (the next free number); never Required. Writing "" again can
	// choose another value: keep the one read.
	EmptyFilled bool
	// RuntimeRequired: the contract test found the firewall requiring this
	// field although the model does not mark it (for example the server of
	// an Unbound host override). Treat it as required for a write.
	RuntimeRequired bool
	// ServerSet: the firewall sets the value itself; it cannot be written.
	ServerSet bool
	// Overwritten: a write endpoint of the resource (add or set) sets this
	// field itself (forced or computed, e.g. the type of a family of
	// entries), so Check, which checks a value for both, refuses a value
	// for it. Only in Info, not in Schemas.
	Overwritten bool
	// WriteOnly: get returns it empty (passwords, API keys), so Get and
	// Rows never have it and a change made elsewhere cannot be seen. From
	// OPNsense 26.1.8 on a raw search answer contains the stored value (a
	// hash, the key blob); the client leaves it out of Rows.
	WriteOnly bool
	// Secret: the value must not be shown (plan output, logs, a tool's
	// answer): every write-only field, and free-text fields whose name
	// says password, secret, key, token, passphrase, community and the
	// like (capability.Field.Secret has the rule). It errs towards hiding.
	Secret bool
	// Volatile: not stored; it cannot be managed, unless Input: then it is a
	// value the write uses (the data a certificate is issued with). Send it with
	// an add; what reads back says nothing about it and is never compared.
	Volatile, Input bool
	// Numbered: an entry added without it gets a number from the firewall (the
	// order of rules); optional, and read back where none was given.
	Numbered bool
	// MayChange: the firewall can store another value than the one sent (a
	// password is hashed); it is not compared.
	MayChange bool
	// AddOnly: given with an add and fixed afterwards; a consumer replaces the
	// entry to change it. Only in Info, not in Schemas.
	AddOnly bool
	// Fixed: names an entry that belongs to the firewall (a ruleset): the entry
	// can be changed, not added or deleted, and this field not at all. Only in
	// Info, not in Schemas.
	Fixed bool
	// StoredIn: the value is kept elsewhere, where another resource can have it
	// too: manage it in one place, and warn when both are.
	StoredIn string
	// Unconfirmed: why no test wrote the field and read it back; "" when one did,
	// or for a resource without a test. Only in Info, not in Schemas.
	Unconfirmed string
	// CustomWrite: the field's type converts values on write in a way the
	// data does not describe, so a value may read back in another form.
	// Conversions the data describes (Write, Case) never count as a
	// difference on read-back.
	CustomWrite bool
	// Write: how the firewall converts a value before storing it: "trim",
	// "lower-trim", "port" (capability.WriteTrim and the like), or "".
	Write string
	// Ordered: a list field whose element order the firewall keeps; a
	// read returns the elements in the order written. Model it as an
	// ordered list; any other list field as a set.
	Ordered bool
	// Members: with Kind KindRows (a list of objects), the members every
	// object has, sorted by Name, each described as a field (its type,
	// options, relations); such a value is a []map[string]string with each
	// of them. Encode and Check check the members.
	Members []FieldInfo
	// LeftOnSet: with Kind KindRows, a set that sends the list leaves the
	// objects it replaces stored on the firewall for good, unused and out of
	// reach of the API (the data's gap rows-left; os-nginx up to its fix in
	// opnsense/plugins#5650). An object left that names an entry keeps that
	// entry from being deleted. Entries.Set sends a list only when it
	// changed; to change it, a consumer deletes the entry and adds it again,
	// as a delete removes the objects.
	LeftOnSet bool
	// Default: the value a new entry gets, nil if none; also nil when the
	// model's default is not a valid value (gap invalid-default in Gaps),
	// because the firewall refuses to save it.
	Default *string
	// Options: the static options; StaticOptions says whether they are the
	// complete list (otherwise the firewall may accept more, and
	// OfferedOptions reads what it offers now).
	Options       []Option
	StaticOptions bool
	// OfferedOnly: the field accepts only keys the firewall offers now
	// (interfaces, certificates, entries of the Relations lists), read
	// with OfferedOptions; CheckOffered checks values against them.
	OfferedOnly bool
	// Case: "lower" or "upper" when the firewall stores the value in that
	// case (ASCII letters); a value written otherwise reads back changed.
	// Compare a read value with the written one in this case to tell a
	// change from drift.
	Case      string
	Relations []Relation // entry lists a relation field points to
	Gaps      []string   // what the data could not derive about the field
}

// Option is an option of a field: the value to send, and how the firewall
// labels and groups it. FieldInfo.Options holds the static options;
// OfferedOptions reads those the firewall offers at runtime.
type Option struct{ Value, Label, Group string }

// Relation names an entry list a relation field points to: its model
// (Source, e.g. "OPNsense.Firewall.Alias"), the path of its entries
// (Items), the resources of the data that serve the list (Resources,
// sorted: one for most lists, one per type for a family of entries such
// as Bind's forward, primary and secondary domains, none when no resource
// serves it), and the conditions an entry must meet to be offered and
// accepted (Filters, all of them). OnDelete: what deleting the entry the
// field names does to the entry that names it, on this firewall's version
// (Info only; "" when the data does not say); OnDeleteWithOthers: the same
// while the field names other entries too (a list field), which can
// differ (an IPsec local naming two certificates keeps the reference to a
// deleted one, naming only it refuses the delete); OnDeleteOnApply: the
// delete's apply does it, until then the reference stays (the firewall
// rules on a deleted interface assignment).
//
// Config instead of Source and Items: a list of the configuration no
// model serves (revocation lists, legacy schedules); no resource creates
// its entries. A value names an entry as Prefix + its field Key + Suffix
// (a gateway by its name, a loopback as lo<deviceId>), without Key by its
// id. Cache: a new entry is offered only up to this long after it was
// made (a configd action keeps its answer): a write naming it before is
// refused as not offered, and a consumer that creates it in the same run
// retries until then.
type Relation struct {
	Source, Items       string
	Config              string
	Key, Prefix, Suffix string
	Cache               time.Duration
	Resources           []string
	Filters             []RelationFilter
	OnDelete            string
	OnDeleteWithOthers  string
	OnDeleteOnApply     bool
}

// What deleting the related entry does to an entry that names it
// (Relation.OnDelete).
const (
	// OnDeleteRefused: the firewall refuses the deletion while this entry
	// names it (ErrDeleteRefused).
	OnDeleteRefused = capability.EffectRefused
	// OnDeleteDeleted: the firewall deletes this entry with it.
	OnDeleteDeleted = capability.EffectDeleted
	// OnDeleteCleared: the firewall removes the related entry from this
	// field.
	OnDeleteCleared = capability.EffectCleared
	// OnDeleteKept: the field keeps naming an entry that is gone: it reads
	// back empty, and the firewall can refuse a later change of this entry
	// until the field names something that exists.
	OnDeleteKept = capability.EffectKept
)

// RelationFilter is a condition on a field of the related entries: the
// field's stored value (a list joined by its separator) must match PHP,
// the model's expression. Pattern is the same test in Go regexp syntax,
// "" when PHP has no Go equivalent: then Match cannot decide; Unless, a
// leading negative lookahead of PHP (^(?!A)B), which the value must not
// match. FalsePasses: a value PHP reads as false ("", "0", a missing
// field) passes, as in a relation field of the model, whose class tests
// `!preg_match(...) && $fieldData != null`; without it (the interface
// fields) such a value is matched like any other.
type RelationFilter struct {
	Field, PHP, Pattern, Unless string
	FalsePasses                 bool
}

// Match reports whether value passes the filter; known is false when the
// filter has no Go form (capability.Filter.Match).
func (f RelationFilter) Match(value string) (match, known bool) {
	return f.capability().Match(value, f.FalsePasses)
}

func (f RelationFilter) capability() capability.Filter {
	return capability.Filter{Field: f.Field, PHP: f.PHP, Pattern: f.Pattern, Unless: f.Unless}
}

// Admits reports whether an entry with the stored values row passes all
// filters of the relation; a field the row lacks reads as "0" (the
// interface fields read a missing element so). known is false when a
// filter that decides has no Go form (capability.Admits).
func (r Relation) Admits(row map[string]string) (match, known bool) {
	fs := make([]capability.Filter, len(r.Filters))
	falsePasses := false
	for i, f := range r.Filters {
		fs[i], falsePasses = f.capability(), f.FalsePasses
	}
	return capability.Admits(fs, falsePasses, row)
}

// relatedResources maps "<model class>#<items>" (class in lower case with
// backslashes, as PHP compares class names) to the entry resources of the
// data that serve that list, sorted: those whose ids a relation field takes.
func relatedResources(data *capability.Set) map[string][]string {
	out := map[string][]string{}
	for _, d := range data.Docs {
		for id, r := range d.Resources {
			_, item, ok := strings.Cut(id, "#")
			if !ok || r.Kind != "entries" {
				continue
			}
			item, _, _ = strings.Cut(item, "@")
			for _, a := range r.API {
				if a.Keyed() != "" {
					continue // named by a key of the firewall; a relation holds the UUID, which the list does not show
				}
				k := relationKey(a.Model, item)
				if !slices.Contains(out[k], id) {
					out[k] = append(out[k], id)
				}
			}
		}
	}
	for _, ids := range out {
		slices.Sort(ids)
	}
	return out
}

func relationKey(class, items string) string {
	return strings.ToLower(strings.ReplaceAll(class, ".", `\`)) + "#" + items
}

// VerifyStatus is a result of the contract test (Verification.Read and
// Write). Only VerifyOK is a pass.
type VerifyStatus = capability.Status

// Results of the contract test.
const (
	VerifyOK       = capability.StatusOK
	VerifyAccepted = capability.StatusAccepted // a failure declared expected upstream
	VerifySkipped  = capability.StatusSkipped  // not tested; Findings say why
	VerifyKnownGap = capability.StatusKnownGap // differs where the data already marks a gap
	VerifyMismatch = capability.StatusMismatch
	VerifyError    = capability.StatusError
)

// Verification is what the contract test of opnsense-api-spec found for a
// resource on a throwaway firewall, in the data that describes this
// firewall's version. Show it to users ("written and read back on 26.7.9",
// "not tested"): an untested resource may behave differently from its
// description. Use Info.WriteVerified to decide whether writing was tested.
type Verification struct {
	Release string // the release the test ran on, e.g. "26.7.9"
	Date    string // when, RFC 3339
	// Read: the reads (get, search) decoded as the data says. Write: an
	// entry was added, changed and deleted, or a settings field set and
	// restored, each read back; it covers the sample fields (entries) or
	// the one changed field (settings), not every field. VerifySkipped and
	// "" mean not written, never a pass.
	Read, Write     VerifyStatus
	Steps           []string // what was done, e.g. add, read-back, set, del
	Findings        []string // why a step did not pass
	RuntimeRequired []string // fields the firewall required although the model does not mark them
	// SameDefinition: this version's data was not tested itself; the result
	// is that of Release, whose description of the resource is identical
	// (same series).
	SameDefinition bool
	// Sample: the values the write test sent (entries), as Get returns
	// them, empty ones left out. A relation field holds the ID of an entry
	// the test created first and deleted afterwards: a consumer that builds
	// an object from the sample creates its own entry there (Relations).
	Sample Values
}

// Info describes a resource in the firewall's version.
type Info struct {
	ID      string
	Kind    string // "settings" or "entries"
	Package string // the package that provides it, e.g. "core" or "os-frr"
	Version string // its installed version
	// SharedWith: other resources that address the same stored data. Manage
	// such data through one of them only; two owners overwrite each other.
	SharedWith []string
	// ReadOnly: why writes are refused ("" if they are allowed).
	ReadOnly string
	// Verified: the contract test result for the data that describes this
	// firewall's version: from this version, or from one with the same
	// description (Verification.SameDefinition); nil if none was tested.
	// Non-nil does not mean written: a result may be read-only, skipped or
	// a known gap; WriteVerified says whether writing was tested.
	Verified *Verification
	// Assumed: the firewall's version of the package is not in the data;
	// the data of the nearest version of the series is used (a warning in
	// Instance().Warnings), so Verified comes from another version.
	Assumed bool
	// Apply: the endpoint that activates saved changes of this resource;
	// ApplyMore: further service actions called after it, in this order
	// (Unbound's blocklists: dnsbl)
	// ("" : saved is active). Resources that share it are activated by one
	// call (Entries.Apply or Settings.Apply of any of them).
	Apply     string
	ApplyMore []string
	// OutsideData: the firewall's version is outside the data (a newer
	// series, or a package older than every version of its series): it is
	// read with the nearest data, writes are refused, and Verified is that
	// data's result, not one for this version. A consumer shows it as not
	// verified (the provider's review board RB-23).
	OutsideData bool
	// Updatable: the version has a set operation, so an entry can be
	// changed in place; false when it can only be added and deleted (a
	// set the data does not describe, as the hand-written one of
	// OPNsense's cron jobs): a consumer replaces the entry instead.
	Updatable bool
	// Once: what only the answer of an add holds (the secret of an API key):
	// Entries.AddIssued returns it, and Add refuses.
	Once []string
	// Addable: entries can be added and deleted; false for a list whose entries
	// belong to the firewall.
	Addable bool
	// NotStored: the form of a tool or an assistant, no setting: writes are
	// refused (ErrNotStored), and Resources and Schemas leave it out.
	NotStored bool
	// Staged: writes to the entries wait for Apply before OPNsense uses them
	// (the interface assignments): until then other resources do not offer a
	// new entry where they filter on a field the apply stores (ErrNotActive);
	// nil for most resources.
	Staged *Staged
	// CustomSave: the firewall stores a write through its own code (gap
	// custom-save), which may change values that were not sent changed, or
	// generate them (tor fills an empty control port password): after a
	// write any field may read back differently, so a consumer cannot know
	// the stored values before it reads them.
	CustomSave bool
	Fields     map[string]FieldInfo
}

// Staged: the fields a write of a staged resource stores at once, by an add
// (AddStores) and by a set (SetStores); the rest waits for the apply.
// Unknown: not reviewed for this version, both empty.
type Staged struct {
	AddStores, SetStores []string
	Unknown              bool
}

// Unconfirmed names the given fields no test wrote and read back, with the
// reason: a consumer warns when one of them is written.
func (in Info) Unconfirmed(v Values) map[string]string {
	out := map[string]string{}
	for name := range v {
		if why := in.Fields[name].Unconfirmed; why != "" {
			out[name] = why
		}
	}
	return out
}

// VerifiedOn names the release the contract test ran on for this
// resource, "" if it was not tested.
func (in Info) VerifiedOn() string {
	if in.Verified == nil {
		return ""
	}
	return in.Verified.Release
}

// WriteVerified reports whether writing this resource was tested on data
// that describes this firewall's version: read and write passed, the
// version is in the data (not Assumed), and for settings the test changed
// a value and restored it (older results only wrote the current value
// back, which an endpoint that stores nothing also passes). A provider
// warns for every resource where it is false.
func (in Info) WriteVerified() bool {
	v := in.Verified
	if v == nil || in.Assumed || v.Read != VerifyOK || v.Write != VerifyOK {
		return false
	}
	return in.Kind != "settings" || slices.Contains(v.Steps, capability.StepReadBackRestore)
}

// Info describes the entry list in the firewall's version.
func (e *Entries) Info() Info { return e.b.info() }

// Info describes the settings resource in the firewall's version.
func (s *Settings) Info() Info { return s.b.info() }

func (b *bound) info() Info {
	in := Info{ID: b.id, Kind: b.res.Kind, Package: b.pkg, Version: b.version,
		SharedWith: slices.Clone(b.res.SharedWith), ReadOnly: b.readOnly, Apply: b.api.Apply,
		ApplyMore: slices.Clone(b.api.ApplyMore), Updatable: b.api.Operations["set"] != nil, OutsideData: b.readOnly != "",
		NotStored: b.api.NotStored, Addable: b.api.Operations["add"] != nil,
		CustomSave: b.customSave(),
		Fields:     map[string]FieldInfo{}}
	if s := b.api.Staged; s != nil {
		in.Staged = &Staged{AddStores: slices.Clone(s.AddStores), SetStores: slices.Clone(s.SetStores), Unknown: s.Unknown}
	}
	if b.c.cfg.ReadOnly {
		in.ReadOnly = readOnlyModeReason
	}
	in.Verified, in.Assumed = verification(b.verified), b.assumed
	var runtime []string
	if in.Verified != nil {
		runtime = in.Verified.RuntimeRequired
	}
	for name, f := range b.res.FieldsFor(b.frag) {
		fi := fieldInfo(name, f, runtime, b.c.related)
		for i := range fi.Relations {
			if fe, ok := b.onDelete(name, fi.Relations[i]); ok {
				fi.Relations[i].OnDelete, fi.Relations[i].OnDeleteWithOthers, fi.Relations[i].OnDeleteOnApply = fe.Effect, fe.For(2), fe.Apply
			}
		}
		fi.Overwritten = b.overwritten(name)
		fi.Fixed = name == b.api.Keyed()
		fi.LeftOnSet = fi.Kind == capability.KindRows && b.api.Operations["set"].HasGap(capability.GapRowsLeft)
		for _, op := range []string{"add", "set"} {
			fi.MayChange = fi.MayChange || b.api.Operations[op].MayChange(name)
		}
		if add := b.api.Operations["add"]; add != nil {
			fi.AddOnly = slices.Contains(add.Takes, name)
		}
		if b.verified != nil {
			fi.Unconfirmed = b.verified.Unconfirmed[name]
		}
		in.Fields[name] = fi
	}
	if add := b.api.Operations["add"]; add != nil {
		in.Once = slices.Clone(add.Once)
	}
	if b.verified != nil && in.Verified != nil {
		in.Verified.Sample = b.sample(b.verified.Sample)
	}
	return in
}

// customSave: the resource, or one of its write operations, is stored
// through own code (gap custom-save).
func (b *bound) customSave() bool {
	return b.api.CustomSave() || b.api.Operations["add"].HasGap(capability.GapCustomSave) || b.api.Operations["set"].HasGap(capability.GapCustomSave)
}

// overwritten: a write operation of the resource (add or set of an entry
// list, set of settings) overwrites the field.
func (b *bound) overwritten(name string) bool {
	if add := b.api.Operations["add"]; add != nil && len(add.Takes) > 0 {
		// the add takes the field, or an update after it does (split)
		now, later := b.later(Values{name: nil}, add)
		return len(later) == 0 && (len(now) == 0 || !slices.Contains(add.Takes, name))
	}
	for _, op := range []string{"add", "set"} {
		if o := b.api.Operations[op]; o != nil {
			if _, ok := o.Overwrites(name); ok {
				return true
			}
		}
	}
	return false
}

// sample decodes a contract test sample (wire values by field path) as
// Get does, write-only fields included; a value that does not decode is
// left out.
func (b *bound) sample(raw map[string]any) Values {
	if raw == nil {
		return nil
	}
	out := Values{}
	for name, f := range b.res.FieldsFor(b.frag) {
		v, ok := lookup(raw, name)
		if !ok || v == nil {
			continue
		}
		s, err := f.Wire(v)
		if err != nil || s == "" {
			continue
		}
		if x, err := f.Decode(s); err == nil {
			out[name] = x
		}
	}
	return out
}

// fieldInfo describes one field variant, as copies.
func fieldInfo(name string, f *capability.Field, runtime []string, related map[string][]string) FieldInfo {
	c := f.Clone()
	fi := FieldInfo{Name: name, Type: c.Type, Kind: c.Kind(), Multiple: c.Multiple,
		Required: c.Required && !c.EmptyFilled && !c.Numbered, Numbered: c.Numbered, Input: c.Input, StoredIn: c.StoredIn, EmptyFilled: c.EmptyFilled, RuntimeRequired: slices.Contains(runtime, name),
		ServerSet: c.ServerSet, WriteOnly: c.WriteOnly, Secret: c.Secret(name), Volatile: c.Volatile, CustomWrite: c.CustomWrite(),
		Default: c.Default, StaticOptions: c.StaticOptions(), OfferedOnly: c.OfferedOnly(), Gaps: c.Gaps}
	if c.Limits != nil {
		fi.Case, fi.Write = c.Limits.Case, c.Limits.Write
	}
	fi.Ordered = c.Ordered()
	if c.Rows != nil {
		for _, m := range slices.Sorted(maps.Keys(c.Rows.Fields)) {
			fi.Members = append(fi.Members, fieldInfo(m, c.Rows.Fields[m], nil, related))
		}
	}
	if slices.Contains(c.Gaps, capability.GapInvalidDefault) {
		fi.Default = nil
	}
	for _, o := range c.Options {
		fi.Options = append(fi.Options, Option{Value: o.Value, Label: o.Label, Group: o.Group})
	}
	for _, r := range c.Relations {
		rel := Relation{Source: r.Source, Items: r.Items, Config: r.Config, Key: r.Key, Prefix: r.Prefix, Suffix: r.Suffix,
			Cache: time.Duration(r.Cache) * time.Second}
		if r.Config == "" {
			rel.Resources = slices.Clone(related[relationKey(r.Source, r.Items)])
		}
		for _, x := range r.Filters {
			rel.Filters = append(rel.Filters, RelationFilter{Field: x.Field, PHP: x.PHP, Pattern: x.Pattern, Unless: x.Unless, FalsePasses: r.FalsePasses})
		}
		fi.Relations = append(fi.Relations, rel)
	}
	return fi
}

// verification copies a result of the data into the client's own type.
func verification(v *capability.ResVerify) *Verification {
	if v == nil {
		return nil
	}
	return &Verification{Release: v.Release, Date: v.Date, Read: v.Read, Write: v.Write,
		Steps: slices.Clone(v.Steps), Findings: slices.Clone(v.Findings),
		RuntimeRequired: slices.Clone(v.RuntimeRequired), SameDefinition: v.SameDefinitionAs != ""}
}

// Check runs every check a write would run, without sending anything: the
// fields exist in this version, the values fit their types and options, no
// field is set by the firewall, and writes are allowed. For an entry list
// the values are checked for both add and set. Use it at plan time; the
// firewall's own validation (ErrValidation) still happens on write.
// Where writes are refused (read-only mode, a package older than the
// data) the values are still checked: the result joins their errors with
// the *ErrReadOnly, so a read-only tool can validate a configuration.
func (e *Entries) Check(v Values) error {
	b := e.b
	return errors.Join(e.checkValues(v), b.writable())
}

func (e *Entries) checkValues(v Values) error {
	b := e.b
	checked := false
	if op := b.api.Operations["add"]; op != nil && len(op.Takes) > 0 {
		now, later := b.later(v, op)
		_, sent, err := b.encode(now, op)
		if err == nil {
			_, err = b.takes(op, sent)
		}
		return errors.Join(err, b.checkLater(later))
	}
	for _, name := range []string{"add", "set"} {
		if op := b.api.Operations[name]; op != nil {
			checked = true
			if _, _, err := b.encode(v, op); err != nil {
				return err
			}
		}
	}
	if !checked {
		_, err := b.op("add")
		return err
	}
	return nil
}

// Check runs every check Set would run, without sending anything (see
// Entries.Check).
func (s *Settings) Check(v Values) error {
	b := s.b
	var valErr error
	if op, err := b.op("set"); err != nil {
		valErr = err
	} else {
		_, _, valErr = b.encode(v, op)
	}
	return errors.Join(valErr, b.writable())
}

// CheckOffered runs Check and, with one read of the template of a new
// entry, checks the fields that accept only keys the firewall offers
// (FieldInfo.OfferedOnly): a reference to an interface, certificate or
// entry that does not exist on this firewall is an *ErrInvalid before
// anything is written. Like Check, it also checks in read-only mode. A key that exists only after another write of the
// same plan (an entry it creates) is not offered yet.
func (e *Entries) CheckOffered(ctx context.Context, v Values) error {
	return errors.Join(e.Check(v), e.b.checkOffered(ctx, v))
}

// CheckOffered runs Check and checks the fields that accept only keys the
// firewall offers against what it offers now (see Entries.CheckOffered).
func (s *Settings) CheckOffered(ctx context.Context, v Values) error {
	return errors.Join(s.Check(v), s.b.checkOffered(ctx, v))
}

func cloneFields(m map[string]*capability.Field) map[string]*capability.Field {
	out := make(map[string]*capability.Field, len(m))
	for k, f := range m {
		out[k] = f.Clone()
	}
	return out
}

// onDelete: what deleting an entry of rel does to an entry of this
// resource that names it in field (a settings field: Items ""), from the
// delete of the related list's resource on this firewall (the first one
// present whose data names the field); false when none does.
func (b *bound) onDelete(field string, rel Relation) (capability.FieldEffect, bool) {
	items := ""
	if _, it, ok := strings.Cut(b.id, "#"); ok {
		items, _, _ = strings.Cut(it, "@")
	}
	for _, id := range rel.Resources {
		t, err := b.c.bind(id, "entries")
		if err != nil {
			continue
		}
		if fe, ok := t.api.Operations["del"].Uses().Effect(b.api.Model, items, field); ok {
			return fe, true
		}
	}
	return capability.FieldEffect{}, false
}
