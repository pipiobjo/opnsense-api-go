// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package capability reads the OPNsense capability data (format 1, see
// https://github.com/pipiobjo/opnsense-api-spec/blob/main/docs/capabilities.md),
// resolves which fragment of each package applies to a firewall, and checks
// values against it before anything is sent.
//
// The package has no network access and no dependency on the client; other
// tools can use it on its own.
package capability

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Format is the capability data format this package reads.
const Format = 1

// Set is a loaded catalog with all package documents.
type Set struct {
	Catalog *Catalog
	Docs    map[string]*Doc // package name -> document ("opnsense" is the core)
}

// Catalog is catalog.json.
type Catalog struct {
	Format    int    `json:"format"`
	Generator string `json:"generator"`
	// DataID identifies the data state (opnsense-api-spec
	// docs/capabilities.md, "Identity and releases"); empty in data built
	// before it existed.
	DataID   string              `json:"data_id,omitempty"`
	Cores    map[string]Core     `json:"cores"`
	Releases []Release           `json:"releases"`
	Packages map[string]PkgEntry `json:"packages"`
	// FrozenSeries: series the spec no longer rebuilds or tests (its ADR
	// 0026): the data is that of their last build and test, and OPNsense
	// no longer supports them. Empty in data built before it existed.
	FrozenSeries []string `json:"frozen_series,omitempty"`
	once         sync.Once
	coresBy      map[string][]coreRef // series -> cores sorted by version, see series()
}

// Core maps a core package version to its release and framework.
type Core struct {
	Release   string `json:"release"`
	Series    string `json:"series"`
	Framework string `json:"framework"`
}

type coreRef struct {
	Version string
	Core
}

// Release is one OPNsense release with its catalog states.
type Release struct {
	Release      string        `json:"release"`
	Series       string        `json:"series"`
	Status       string        `json:"status"`
	Current      string        `json:"current"`
	Compositions []Composition `json:"compositions"`
}

// Composition is one catalog state of a release.
type Composition struct {
	ID        string            `json:"id"`
	Generator string            `json:"generator"`
	Core      string            `json:"core"`
	Framework string            `json:"framework"`
	Fragments map[string]string `json:"fragments"`
	Verified  *Verification     `json:"verified,omitempty"`
}

// Verification is the contract test run of a composition.
type Verification struct {
	Date      string         `json:"date"`
	Generator string         `json:"generator"`
	Instance  string         `json:"instance"`
	Packages  []string       `json:"packages"`
	Results   map[string]int `json:"results"`
}

// PkgEntry lists a package document.
type PkgEntry struct {
	File      string   `json:"file"`
	Fragments []string `json:"fragments"`
}

// Doc is the capability document of one package.
type Doc struct {
	Format    int                          `json:"format"`
	Package   string                       `json:"package"`
	Generator string                       `json:"generator"`
	Fragments map[string]FragmentInfo      `json:"fragments"`
	Select    map[string]map[string]string `json:"select"` // framework -> version -> fragment
	Resources map[string]*Resource         `json:"resources"`
	Actions   map[string][]*Action         `json:"actions,omitempty"`
	// Missing: per fragment, what the package has and no resource describes
	// (a list, settings, a call of a web page), with the reason.
	Missing map[string]map[string]string `json:"missing,omitempty"`
}

// FragmentInfo says where a fragment was seen.
type FragmentInfo struct {
	Versions []string `json:"versions"`
	Cores    []string `json:"cores"`
	Releases []string `json:"releases"`
	Order    int      `json:"order"`
}

// Resource is a settings model or an entry list.
type Resource struct {
	Kind string `json:"kind"` // settings, entries
	// Family: one of several resources on the same model path, told apart
	// by their own add and search endpoints (bind primary, secondary and
	// forward domains); the identifier ends in "@<family>".
	Family     string                `json:"family,omitempty"`
	In         []string              `json:"in"`
	API        []*API                `json:"api"`
	Fields     map[string][]*Field   `json:"fields"`
	Verified   map[string]*ResVerify `json:"verified,omitempty"`
	SharedWith []string              `json:"shared_with,omitempty"`
}

// API is how a resource is addressed in some fragments.
type API struct {
	In        In     `json:"in"`
	Model     string `json:"model"`
	ModelPath string `json:"model_path,omitempty"`
	Wrapper   string `json:"wrapper,omitempty"`
	Apply     string `json:"apply,omitempty"`
	// ApplyMore: further service actions that activate changes, called
	// after Apply in this order (the data's ADR 0024)
	ApplyMore []string `json:"apply_more,omitempty"`
	// ApplyOthers: activations of other services that collect this
	// resource's data through a plugin hook (Unbound registers the names of
	// Kea's reservations), called after Apply and ApplyMore when every
	// condition holds
	ApplyOthers []*ApplyOther         `json:"apply_others,omitempty"`
	Operations  map[string]*Operation `json:"operations"`
	// NotStored: the form of a tool or an assistant (auth/priv, the setup
	// assistant, diagnostics). OPNsense keeps it in memory only: a set
	// changes no configuration, also when it answers "saved".
	NotStored bool `json:"not_stored,omitempty"`
	// Staged: writes to the entries wait for Apply before OPNsense uses
	// them (the interface assignments); nil for most resources.
	Staged *Staged `json:"staged,omitempty"`
	// Gaps of the stored data as a whole; "custom-save": the model saves
	// through its own code, or the entries are converted on the way, so
	// values may be changed or dropped depending on other fields.
	Gaps []string `json:"gaps,omitempty"`
}

// Staged: writes to the entries of a resource wait for its apply endpoint,
// except the fields AddStores (stored by an add) and SetStores (by a set).
// Until the apply, other resources see a new entry with only AddStores: a
// field whose relation filters on another field of it does not offer it
// yet. Unknown: the fields stored at once are not reviewed (both empty).
type Staged struct {
	AddStores []string `json:"add_stores"`
	SetStores []string `json:"set_stores"`
	Unknown   bool     `json:"unknown,omitempty"`
}

// Keyed is the field that names the entries of a list that belongs to the
// firewall (Operation.Key), "" for a list whose entries have a UUID.
func (a *API) Keyed() string {
	for _, op := range a.Operations {
		if op != nil && op.Key != "" {
			return op.Key
		}
	}
	return ""
}

// CustomSave reports whether the firewall stores this resource through
// its own code (gap custom-save).
func (a *API) CustomSave() bool { return a != nil && slices.Contains(a.Gaps, GapCustomSave) }

// Gap codes of the capability data that change what the client does. The
// spec repository defines all codes (internal/gap, docs/concepts.md);
// codes not listed here are carried in the data but do not change
// behaviour.
const (
	GapCustomSave        = "custom-save"         // stored or loaded through own code: read-back may differ
	GapCustomWrite       = "custom-write"        // the field type converts values on write
	GapCustomReadShape   = "custom-read-shape"   // the field type renders its value with own code on read
	GapOverlayUnknown    = "overlay-unknown"     // the endpoint overwrites fields it does not declare
	GapResultNotReturned = "result-not-returned" // the endpoint answers nothing; the existence check decides
	GapIDNotReturned     = "id-not-returned"     // an add answers "saved" without the new entry's uuid; the search finds it
	GapOptionsDynamic    = "options-dynamic"     // the firewall decides the options at run time
	GapInvalidDefault    = "invalid-default"     // the model's default is not a valid value (upstream error)
	GapModelValidation   = "model-validation"    // the model checks the field together with other fields or entries
	GapEmptyNotShown     = "empty-not-shown"     // an empty value reads as null or as a value from elsewhere
	GapRowsLeft          = "rows-left"           // a set that sends a list of objects leaves the replaced objects stored (upstream error)
)

// HasGap reports whether the operation carries the gap code.
func (o *Operation) HasGap(code string) bool { return o != nil && slices.Contains(o.Gaps, code) }

// Uses: the in_use statement of a delete, nil for none (also for a nil
// operation).
func (o *Operation) Uses() *InUse {
	if o == nil {
		return nil
	}
	return o.InUse
}

// Operation is one endpoint of a resource.
type Operation struct {
	Path    string   `json:"path"`
	Methods []string `json:"methods"`
	Params  []string `json:"params,omitempty"`
	Wrapper string   `json:"wrapper,omitempty"`
	Outer   string   `json:"outer,omitempty"`
	// Forced: fields this endpoint sets to a fixed value; Computed: fields
	// it fills itself. Values sent for them are overwritten.
	Forced   map[string]string `json:"forced,omitempty"`
	Computed []string          `json:"computed,omitempty"`
	// MayCompute: fields the endpoint fills under a condition only: a value is
	// taken, and can read back changed. Sends: values every change must send
	// unless the caller has others.
	MayCompute []string          `json:"may_compute,omitempty"`
	Sends      map[string]string `json:"sends,omitempty"`
	// Transformed: writable fields stored in another form than sent (for
	// example base64-encoded); they read back differently.
	Transformed []string `json:"transformed,omitempty"`
	// Adds: keys an item get answers with besides the model's fields, set
	// by the action itself (IPsec connections: uuid, org_uuid); never
	// stored, and Get leaves them out.
	Adds []string `json:"adds,omitempty"`
	// Answer: how the endpoint says that it stored the values, when it is
	// not {"result": "saved"} (nil).
	Answer *Answer `json:"answer,omitempty"`
	// Section: a settings get shows, a set takes, only this section.
	Section string `json:"section,omitempty"`
	// Key: the entries are the firewall's own, named by this field instead
	// of a UUID. Map: one object for the whole list, its keys are the values
	// of Key; MapField: each key holds the value of this one field.
	Key      string `json:"key,omitempty"`
	Map      bool   `json:"map,omitempty"`
	MapField string `json:"map_field,omitempty"`
	// IDField: the key of the body that holds the UUID of an update (the path
	// has none). Needs: fields every update must send. Replaces: an add with
	// the value of this field another entry has updates that entry.
	IDField  string   `json:"id_field,omitempty"`
	Needs    []string `json:"needs,omitempty"`
	Replaces string   `json:"replaces,omitempty"`
	// Requires: what must be true before the operation is called.
	Requires []Condition `json:"requires,omitempty"`
	// Joins: fields that go and come as one value under a key of its own.
	Joins []Join `json:"joins,omitempty"`
	// Takes: the parameters of the path are the values of these fields, there
	// is no body. Returns: fields of the new entry in the answer. Once:
	// values only this answer holds (an API key's secret).
	Takes   []string `json:"takes,omitempty"`
	Returns []string `json:"returns,omitempty"`
	Once    []string `json:"once,omitempty"`
	// InUse: of a delete, what becomes of the entries that name the deleted
	// one in a relation field; nil when the data does not know.
	InUse  *InUse   `json:"in_use,omitempty"`
	Source string   `json:"source"`
	Gaps   []string `json:"gaps,omitempty"`
}

// InUse: what a delete does with each field that names the deleted entry
// (Fields: every such field of the release), and Note: what it refuses
// besides, not because of a field (a system user, a locked interface
// assignment).
type InUse struct {
	Fields []FieldEffect `json:"fields,omitempty"`
	Note   string        `json:"note,omitempty"`
}

// FieldEffect: field Field of the entries of list Items of model class
// Model (Items "": a field of the model's settings) and what the delete
// does to such an entry (Effect*). OnlyValue: Effect holds while the
// deleted entry is the field's only value; with others Otherwise does.
// Apply: the delete's apply endpoint does it; until then the reference
// stays.
type FieldEffect struct {
	Model     string `json:"model"`
	Items     string `json:"items,omitempty"`
	Field     string `json:"field"`
	Effect    string `json:"effect"`
	OnlyValue bool   `json:"only_value,omitempty"`
	Otherwise string `json:"otherwise,omitempty"`
	Apply     bool   `json:"apply,omitempty"`
}

// Effects of a delete on an entry that names the deleted one
// (FieldEffect.Effect).
const (
	EffectRefused = "refused" // the firewall deletes nothing while the field names it
	EffectDeleted = "deleted" // deleted with it
	EffectCleared = "cleared" // the deleted entry is removed from its field
	EffectKept    = "kept"    // the field keeps naming an entry that is gone
)

// Effect: what the delete does to an entry of list items of model class
// model whose field names the deleted entry; false when the data names no
// such field. Class names compare as PHP does (case, dots or backslashes).
func (u *InUse) Effect(model, items, field string) (FieldEffect, bool) {
	if u == nil {
		return FieldEffect{}, false
	}
	key := func(c string) string { return strings.ToLower(strings.ReplaceAll(c, ".", `\`)) }
	for _, f := range u.Fields {
		if key(f.Model) == key(model) && f.Items == items && f.Field == field {
			return f, true
		}
	}
	return FieldEffect{}, false
}

// For: the effect on an entry whose field holds values values (the
// deleted entry among them).
func (f FieldEffect) For(values int) string {
	if f.OnlyValue && values > 1 {
		return f.Otherwise
	}
	return f.Effect
}

// Condition: without it the firewall refuses the operation. It is about the
// settings Resource, or without one about the entry itself: Field has Value, or is
// a list that holds the value the entry has in its field Holds.
type Condition struct {
	Resource string `json:"resource,omitempty"`
	Field    string `json:"field"`
	Value    string `json:"value,omitempty"`
	Holds    string `json:"holds,omitempty"`
	// Match: Resource is a list of entries ("#"): one of them has the value in
	// Field, and in this field the same as the entry.
	Match string `json:"match,omitempty"`
}

// Join: the endpoint takes and shows Fields as one value under Key, their values
// in order joined by Separator (the address of a virtual IP, "192.0.2.10/24").
type Join struct {
	Key       string   `json:"key"`
	Fields    []string `json:"fields"`
	Separator string   `json:"separator"`
}

// Answer describes the answer of a write endpoint with its own code: the
// key that holds the verdict, the value that says the values were stored,
// and the one that says they were refused. An empty Saved: any other value
// than Failed means stored (os-zerotier answers with the output of the
// service it starts afterwards). An empty Failed: no value says that nothing
// was stored (os-relayd).
type Answer struct {
	Key    string `json:"key"`
	Saved  string `json:"saved,omitempty"`
	Failed string `json:"failed,omitempty"`
	// Error: no value decides but this key: an answer that has it (null too)
	// says that nothing was stored, one with Key and without it that it was.
	Error string `json:"error,omitempty"`
}

// NotFound is the answer for an entry that does not exist: never stored,
// never deleted.
const NotFound = "not found"

// Judge reads the verdict of a write answer: stored, refused, or neither
// (an answer the data does not know). A nil Answer is the base class's.
func (a *Answer) Judge(resp map[string]any) (saved, refused bool) {
	if a == nil {
		a = &Answer{Key: "result", Saved: "saved", Failed: "failed"}
	}
	v, ok := resp[a.Key].(string)
	if a.Error != "" {
		if _, bad := resp[a.Error]; bad {
			return false, true
		}
		return ok, false
	}
	switch {
	case !ok, v == NotFound:
		return false, false
	case v == a.Failed && v != "":
		return false, true
	case a.Saved == "":
		return true, false
	}
	return v == a.Saved, false
}

// MayChange reports whether the endpoint can store another value than sent.
func (o *Operation) MayChange(field string) bool {
	return o != nil && slices.Contains(o.MayCompute, field)
}

// Issues reports whether an add of some version answers with values nothing
// shows again (Operation.Once: an API key's secret). The ids of such a list are
// made from the credential and belong in no log or error text.
func (r *Resource) Issues() bool {
	return slices.ContainsFunc(r.API, func(a *API) bool {
		return a != nil && a.Operations["add"] != nil && len(a.Operations["add"].Once) > 0
	})
}

// Unmanaged reports whether a value for the field is refused: the firewall
// works it out itself when it is read.
func (f *Field) Unmanaged() bool { return f.Volatile && !f.Input }

// Template reports whether the endpoint (an item get) answers without an
// id with the template of a new entry: its id parameter is optional
// ("uuid?"; interface assignments name it "ifname?").
func (o *Operation) Template() bool {
	return o != nil && len(o.Params) > 0 && strings.HasSuffix(o.Params[0], "?")
}

// Transforms reports whether the endpoint stores the field in another form.
func (o *Operation) Transforms(field string) bool {
	for _, t := range o.Transformed {
		if t == field {
			return true
		}
	}
	return false
}

// Overwrites reports whether the endpoint overwrites the field, and how.
func (o *Operation) Overwrites(field string) (string, bool) {
	if v, ok := o.Forced[field]; ok {
		return fmt.Sprintf("forced to %q by %s", v, o.Path), true
	}
	for _, c := range o.Computed {
		if c == field {
			return "computed by " + o.Path, true
		}
	}
	return "", false
}

// Field is one variant of a field.
type Field struct {
	In        In     `json:"in"`
	Type      string `json:"type"`
	Base      string `json:"base,omitempty"`
	ReadShape string `json:"read_shape,omitempty"`
	Multiple  bool   `json:"multiple,omitempty"`
	Required  bool   `json:"required,omitempty"`
	Volatile  bool   `json:"volatile,omitempty"`
	// StoredIn: the value is kept elsewhere, where another resource can have
	// it too. Input: volatile, but used while the entry is stored (the data a
	// certificate is issued with): sent, never compared.
	StoredIn string `json:"stored_in,omitempty"`
	Input    bool   `json:"input,omitempty"`
	// List: the value is a list of elements joined by List.Separator
	// (multiple option fields, AsList set fields, alias content); nil for
	// a single value.
	List *List `json:"list,omitempty"`
	// ServerSet: the firewall fills the field itself or discards a value
	// sent (unique ids, audit fields, legacy links);
	// WriteOnly: get returns it empty (passwords; search may return the
	// stored value from OPNsense 26.1.8 on); EmptyIgnored: writing "" does
	// not clear it. All come from the data, so the client keeps no list of
	// field types.
	ServerSet    bool `json:"server_set,omitempty"`
	WriteOnly    bool `json:"write_only,omitempty"`
	EmptyIgnored bool `json:"empty_ignored,omitempty"`
	// EmptyFilled: for "" the firewall stores a value of its own, so a
	// required field may be left empty (OpenVPN's vpnid).
	EmptyFilled bool `json:"empty_filled,omitempty"`
	// Numbered: an entry added without the field gets a number of its own (the
	// order of firewall rules, WireGuard's instance); a number sent is stored.
	Numbered bool `json:"numbered,omitempty"`
	// Rows: with ReadShape "rows", the members of a list of objects.
	Rows        *Rows             `json:"rows,omitempty"`
	Default     *string           `json:"default,omitempty"`
	Options     []Option          `json:"options,omitempty"`
	Relations   []Relation        `json:"relations,omitempty"`
	Constraints map[string]string `json:"constraints,omitempty"`
	// Limits: what the field's own validators enforce beyond type and
	// options, where the data can state it (nil: none known).
	Limits *Limits  `json:"limits,omitempty"`
	Gaps   []string `json:"gaps,omitempty"`
}

// Rows describes a field whose value is a JSON list of objects, kept by the
// firewall as entries of the list Items (os-nginx). Every object needs every
// member; a member is a plain string in both directions.
type Rows struct {
	Items  string            `json:"items"`
	Fields map[string]*Field `json:"fields"`
}

// Limits are the rules a field's classes enforce on a non-empty value,
// as far as the data states them (the data's docs/capabilities.md,
// section "limits" and "Formats"): an integer range; a pattern whose first
// match must be the whole value (OPNsense's mask, in Go regexp syntax;
// Bytes: matched against the value's bytes, PerElement: against each list
// element); a length; characters the value may not contain; a format.
type Limits struct {
	Minimum    *int64       `json:"minimum,omitempty"`
	Maximum    *int64       `json:"maximum,omitempty"`
	Pattern    string       `json:"pattern,omitempty"`
	Bytes      bool         `json:"bytes,omitempty"`
	MinLength  *int64       `json:"min_length,omitempty"`
	MaxLength  *int64       `json:"max_length,omitempty"`
	PerElement bool         `json:"per_element,omitempty"`
	Forbidden  string       `json:"forbidden,omitempty"`
	Format     *ValueFormat `json:"format,omitempty"`
	// Offered: the value (each element of a list) must be a key the
	// firewall offers for the field when read (interfaces, certificates,
	// entries of other lists; the data's ADR 0019). Field.CheckOffered
	// checks it against keys read from the firewall.
	Offered bool `json:"offered,omitempty"`
	// Unreviewed: code forms of the field's classes nobody reviewed, whose
	// checks the contract test's probes confirmed (informational; the
	// data's ADR 0018)
	Unreviewed []string `json:"unreviewed,omitempty"`
	// Case: the firewall stores the value in this case (CaseLower or
	// CaseUpper, ASCII letters only) and checks the stored value; a value
	// written in another case reads back changed (the data's ADR 0020).
	// Field.Stored gives the value as stored.
	Case string `json:"case,omitempty"`
	// Write: how the field's class converts a value written through the
	// API before it is stored and checked (WriteTrim, WriteLowerTrim,
	// WritePort; the data's ADR 0022). Field.Stored applies it. A value
	// this client does not know makes the field CustomWrite.
	Write string `json:"write,omitempty"`
}

// Limits.Case values
const (
	CaseLower = "lower"
	CaseUpper = "upper"
)

// Limits.Write values
const (
	WriteTrim      = "trim"       // spaces, tabs, line breaks, NUL, vertical tabs around the value removed (PHP trim)
	WriteLowerTrim = "lower-trim" // ASCII letters in lower case, then trimmed
	WritePort      = "port"       // lower case and trimmed when that gives "any" or a service name (Format.Services)
)

// ValueFormat is the form of value a field class accepts (formats.go checks
// it; the data's docs/capabilities.md, section Formats, defines it).
type ValueFormat struct {
	Kind           string   `json:"kind"`
	Family         string   `json:"family,omitempty"`
	Netmask        string   `json:"netmask,omitempty"`
	Any            bool     `json:"any,omitempty"`
	Strict         bool     `json:"strict,omitempty"`
	IP             bool     `json:"ip,omitempty"`
	HostWildcard   bool     `json:"host_wildcard,omitempty"`
	DomainWildcard bool     `json:"domain_wildcard,omitempty"`
	ZoneRoot       bool     `json:"zone_root,omitempty"`
	DNSName        bool     `json:"dns_name,omitempty"`
	EachElement    bool     `json:"each_element,omitempty"`
	PortOptional   bool     `json:"port_optional,omitempty"`
	Hostname       bool     `json:"hostname,omitempty"`
	Services       []string `json:"services,omitempty"`
	Ranges         bool     `json:"ranges,omitempty"`
	Aliases        bool     `json:"aliases,omitempty"`
	RangeSpaces    bool     `json:"range_spaces,omitempty"`
}

// List describes a list-valued field: the separator between the elements
// on the wire, and whether the firewall keeps the order written (a read
// returns the elements in that order).
type List struct {
	Separator string `json:"separator"`
	Ordered   bool   `json:"ordered"`
}

// Option is a static option of a field.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
	Group string `json:"group,omitempty"`
}

// Relation names the entry list a relation field points to.
type Relation struct {
	Source string `json:"source,omitempty"`
	Items  string `json:"items,omitempty"`
	// Filters: conditions an entry of the list must meet to be offered
	// (and accepted); all of them, sorted by field.
	Filters []Filter `json:"filters,omitempty"`
	// FalsePasses: a value PHP reads as false ("", "0", a missing field)
	// passes every filter (a relation field of the model); without it a
	// missing field reads as "0" and is matched (the interface fields).
	FalsePasses bool `json:"false_passes,omitempty"`
	// Config instead of Source and Items: a list of the configuration that
	// no model serves (legacy schedules, revocation lists): no resource can
	// create its entries. A value names an entry as Prefix + the entry's
	// field Key + Suffix, without Key by its id (an assignment's opt1, a
	// UUID). Cache: a new entry is offered up to this many seconds after it
	// was made (a configd action keeps its answer); a write naming it
	// before is refused as not offered.
	Config string `json:"config,omitempty"`
	Key    string `json:"key,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	Suffix string `json:"suffix,omitempty"`
	Cache  int    `json:"cache,omitempty"`
}

// Filter is a condition on a field of the entries a relation offers: the
// field's value must match the model's PCRE (PHP). Pattern is the same
// test in Go regexp syntax ("" when PHP has no Go equivalent): an
// unanchored search, as preg_match does; Unless, a leading negative
// lookahead of PHP (^(?!A)B), which a matching value must not match.
type Filter struct {
	Field   string `json:"field"`
	PHP     string `json:"php"`
	Pattern string `json:"pattern,omitempty"`
	Unless  string `json:"unless,omitempty"`
}

// Action is an endpoint that is not a resource operation.
type Action struct {
	In      []string `json:"in"`
	Kind    string   `json:"kind"`
	Methods []string `json:"methods"`
	Params  []string `json:"params,omitempty"`
	Model   string   `json:"model,omitempty"`
	Source  string   `json:"source"`
	Gaps    []string `json:"gaps,omitempty"`
	// Done: how an activation says that it did its work, where that is not "ok".
	Done *Done `json:"done,omitempty"`
	// Service: what an activation starts and stops.
	Service *Service `json:"service,omitempty"`
}

// Done names the key of an activation's answer and every value that means
// success ("no change" is one).
type Done struct {
	Key    string   `json:"key"`
	Values []string `json:"done"`
}

// Judge reports whether the answer means success.
func (d *Done) Judge(resp map[string]any) bool {
	v, ok := resp[d.Key].(string)
	return ok && slices.Contains(d.Values, v)
}

// Service is the service behind an activation. Status answers "running",
// "stopped", "disabled" or "unknown". The switch is the field Enabled below
// Wrapper in the answer of Get, or, where no settings field switches the
// service (IPsec), Switch: POST with /1 or /0 behind it, read from Switched.
type Service struct {
	Status   string `json:"status"`
	Get      string `json:"get,omitempty"`
	Set      string `json:"set,omitempty"`
	Wrapper  string `json:"wrapper,omitempty"`
	Enabled  string `json:"enabled,omitempty"`
	Switch   string `json:"switch,omitempty"`
	Switched string `json:"switched,omitempty"`
}

// ResVerify is the contract test result of a resource in one fragment.
type ResVerify struct {
	Release     string `json:"release"`
	Composition string `json:"composition"`
	Generator   string `json:"generator"`
	Date        string `json:"date"`
	Read        Status `json:"read,omitempty"`
	Write       Status `json:"write,omitempty"`
	// Steps: what was done; see the Step constants.
	Steps           []string       `json:"steps,omitempty"`
	Sample          map[string]any `json:"sample,omitempty"`
	Generated       []string       `json:"generated,omitempty"`
	RuntimeRequired []string       `json:"runtime_required,omitempty"`
	Findings        []string       `json:"findings,omitempty"`
	// SameDefinitionAs: this fragment was not tested itself; the result is
	// that of the named fragment of the same series, whose api and field
	// variants are identical. Empty: tested itself.
	SameDefinitionAs string `json:"same_definition_as,omitempty"`
	// ReturnedBySearch: write-only fields whose stored value the search
	// answer contained in this run.
	ReturnedBySearch []string `json:"returned_by_search,omitempty"`
	// Unconfirmed: settings for which no value was written and read back, with
	// the reason.
	Unconfirmed map[string]string `json:"unconfirmed,omitempty"`
	// Lacks: what the test VM does not have, which is why Write was skipped.
	Lacks string `json:"lacks,omitempty"`
	// Activation: the worst status of Apply and ApplyMore, "" when one was
	// not called; ActivationSteps: "answered" (it reported success), "on" and
	// "off" (the service followed its switch), "effect".
	Activation      Status   `json:"activation,omitempty"`
	ActivationSteps []string `json:"activation_steps,omitempty"`
	// Probe: status of the field probes; Probes: per field, the values the
	// firewall accepted and rejected, each written alone to an otherwise
	// valid object (spec ADR 0017).
	Probe  Status               `json:"probe,omitempty"`
	Probes map[string]*Verdicts `json:"probes,omitempty"`
}

// Verdicts are the firewall's verdicts on values of one field.
type Verdicts struct {
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	// Offered: for a field with Limits.Offered, the keys the firewall
	// offered when the probes ran; the verdicts hold against those
	Offered []string `json:"offered,omitempty"`
}

// Status is a result of the contract test (ResVerify.Read and Write); the
// spec repository defines the vocabulary (internal/verify, status.go).
type Status string

// Results of the contract test. Only StatusOK is a pass.
const (
	StatusOK       Status = "ok"
	StatusAccepted Status = "accepted"  // a failure declared expected upstream (verify/accepted.json)
	StatusSkipped  Status = "skipped"   // not tested; the findings say why
	StatusKnownGap Status = "known-gap" // differs where the data already marks a gap
	StatusMismatch Status = "mismatch"
	StatusError    Status = "error"
)

// Steps of a write test (ResVerify.Steps) that change what a result means.
const (
	// StepReadBackRestore: a settings write changed a field to another
	// value, read it back, restored it and read it back again (generator
	// 0.10.0 and later). Without it, a settings "ok" only wrote the current
	// value back, which an endpoint that stores nothing also passes.
	StepReadBackRestore = "read-back-restore"
)

// In is "*" (every fragment of the resource) or a list of fragments.
type In struct {
	All    bool
	Hashes []string
}

// UnmarshalJSON reads "*" or a list of hashes.
func (in *In) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if s != "*" {
			return fmt.Errorf("in: %q is neither \"*\" nor a list", s)
		}
		in.All = true
		return nil
	}
	return json.Unmarshal(b, &in.Hashes)
}

// MarshalJSON writes "*" or the list.
func (in In) MarshalJSON() ([]byte, error) {
	if in.All {
		return []byte(`"*"`), nil
	}
	return json.Marshal(in.Hashes)
}

// Has reports whether fragment h is covered.
func (in In) Has(h string) bool {
	if in.All {
		return true
	}
	for _, x := range in.Hashes {
		if x == h {
			return true
		}
	}
	return false
}

// Available reports whether the resource exists in fragment h.
func (r *Resource) Available(h string) bool {
	for _, x := range r.In {
		if x == h {
			return true
		}
	}
	return false
}

// APIFor returns the API variant of fragment h, or nil.
func (r *Resource) APIFor(h string) *API {
	if !r.Available(h) {
		return nil
	}
	for _, a := range r.API {
		if a.In.Has(h) {
			return a
		}
	}
	return nil
}

// FieldFor returns the variant of a field in fragment h, or nil.
func (r *Resource) FieldFor(name, h string) *Field {
	if !r.Available(h) {
		return nil
	}
	for _, f := range r.Fields[name] {
		if f.In.Has(h) {
			return f
		}
	}
	return nil
}

// Clone returns a deep copy, so a caller can change it without changing the
// data the client works with.
func (f *Field) Clone() *Field {
	if f == nil {
		return nil
	}
	c := *f
	c.In = In{All: f.In.All, Hashes: slices.Clone(f.In.Hashes)}
	if f.Default != nil {
		d := *f.Default
		c.Default = &d
	}
	c.Options = slices.Clone(f.Options)
	c.Relations = slices.Clone(f.Relations)
	for i := range c.Relations {
		c.Relations[i].Filters = slices.Clone(f.Relations[i].Filters)
	}
	c.Gaps = slices.Clone(f.Gaps)
	if f.Limits != nil {
		l := *f.Limits
		if l.Format != nil {
			fm := *l.Format
			fm.Services = slices.Clone(fm.Services)
			l.Format = &fm
		}
		l.Unreviewed = slices.Clone(l.Unreviewed)
		c.Limits = &l // the pointers inside are never written through
	}
	if f.Rows != nil {
		r := Rows{Items: f.Rows.Items, Fields: make(map[string]*Field, len(f.Rows.Fields))}
		for k, m := range f.Rows.Fields {
			r.Fields[k] = m.Clone()
		}
		c.Rows = &r
	}
	if f.Constraints != nil {
		c.Constraints = make(map[string]string, len(f.Constraints))
		for k, v := range f.Constraints {
			c.Constraints[k] = v
		}
	}
	return &c
}

// FieldsFor returns all fields that exist in fragment h.
func (r *Resource) FieldsFor(h string) map[string]*Field {
	out := map[string]*Field{}
	for name := range r.Fields {
		if f := r.FieldFor(name, h); f != nil {
			out[name] = f
		}
	}
	return out
}

// MaxFile is the largest data file Load reads (the core document is about
// 2 MB).
const MaxFile = 64 << 20

// MaxPackages and MaxTotal bound a whole load (today: 75 packages, about
// 4 MB): a crafted catalog cannot make Load read without end.
const (
	MaxPackages = 1000
	MaxTotal    = 512 << 20
)

// Load reads catalog.json and capabilities/<package>.json from fsys (for
// example os.DirFS of an unpacked catalog release) and checks the result.
// The directory is trusted input: os.DirFS follows symbolic links.
func Load(fsys fs.FS) (*Set, error) {
	raw, err := readFile(fsys, "catalog.json")
	if err != nil {
		return nil, err
	}
	cat, err := ParseCatalog(raw)
	if err != nil {
		return nil, err
	}
	if len(cat.Packages) > MaxPackages {
		return nil, fmt.Errorf("catalog: %d packages, more than %d", len(cat.Packages), MaxPackages)
	}
	s := &Set{Catalog: cat, Docs: map[string]*Doc{}}
	total := len(raw)
	names := make([]string, 0, len(cat.Packages))
	for name := range cat.Packages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		file := path.Clean(cat.Packages[name].File)
		if !fs.ValidPath(file) || file == "." || strings.HasPrefix(file, "../") {
			return nil, fmt.Errorf("catalog: bad file name for %s: %q", name, cat.Packages[name].File)
		}
		b, err := readFile(fsys, file)
		if err != nil {
			return nil, err
		}
		if total += len(b); total > MaxTotal {
			return nil, fmt.Errorf("catalog: data larger than %d bytes in total", MaxTotal)
		}
		d, err := ParseDoc(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if d.Package != name {
			return nil, fmt.Errorf("%s: document is for %q, catalog says %q", file, d.Package, name)
		}
		s.Docs[name] = d
	}
	return s, s.Check()
}

func readFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, MaxFile)
	}
	return b, nil
}

// ParseCatalog decodes catalog.json and refuses an unknown format.
func ParseCatalog(b []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	if c.Format != Format {
		return nil, fmt.Errorf("catalog: format %d, this client reads format %d", c.Format, Format)
	}
	return &c, nil
}

// ParseDoc decodes a package document and refuses an unknown format.
func ParseDoc(b []byte) (*Doc, error) {
	var d Doc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	if d.Format != Format {
		return nil, fmt.Errorf("format %d, this client reads format %d", d.Format, Format)
	}
	return &d, nil
}

// series returns the cores of a series sorted by version; the index is
// built once, on first use (safe for concurrent use).
func (c *Catalog) series(name string) []coreRef {
	c.once.Do(func() {
		c.coresBy = map[string][]coreRef{}
		for v, core := range c.Cores {
			c.coresBy[core.Series] = append(c.coresBy[core.Series], coreRef{v, core})
		}
		for s := range c.coresBy {
			refs := c.coresBy[s]
			sort.Slice(refs, func(i, j int) bool { return CompareVersions(refs[i].Version, refs[j].Version) < 0 })
		}
	})
	return c.coresBy[name]
}

// Check verifies the structure and the references inside the set, so that
// nothing later has to guard against missing parts: a catalog and a core
// document exist; every selection, resource and variant names known
// fragments; every fragment of a resource is covered by exactly one API
// variant; paths have the shape of checkPaths; no entry is null.
func (s *Set) Check() error {
	if s == nil || s.Catalog == nil {
		return errors.New("capability: no catalog")
	}
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	for v, c := range s.Catalog.Cores {
		if c.Framework == "" || c.Series == "" {
			add("catalog: core %s lacks framework or series", v)
		}
	}
	if s.Docs[CorePackage] == nil {
		add("capability: no document for the core (%s)", CorePackage)
	}
	for name, d := range s.Docs {
		if d == nil {
			add("%s: null document", name)
			continue
		}
		for fw, byVersion := range d.Select {
			for v, h := range byVersion {
				if _, ok := d.Fragments[h]; !ok {
					add("%s: select[%s][%s] names unknown fragment %s", name, fw, v, h)
				}
			}
		}
		for p, variants := range d.Actions {
			for i, a := range variants {
				if a == nil {
					add("%s: null variant %d of action %s", name, i, p)
				} else if a.Service != nil {
					if err := checkService(p, a.Service); err != nil {
						add("%s: action %s: %v", name, p, err)
					}
				}
			}
		}
		for id, r := range d.Resources {
			if r == nil {
				add("%s %s: null resource", name, id)
				continue
			}
			if r.Kind != "settings" && r.Kind != "entries" {
				add("%s %s: unknown kind %q", name, id, r.Kind)
			}
			for i, a := range r.API {
				if a == nil {
					add("%s %s: null api variant %d", name, id, i)
					continue
				}
				for _, err := range checkPaths(id, a) {
					add("%s %s: %v", name, id, err)
				}
			}
			for f, variants := range r.Fields {
				for i, v := range variants {
					if v == nil {
						add("%s %s: null variant %d of field %s", name, id, i, f)
					}
				}
			}
			for _, h := range r.In {
				if _, ok := d.Fragments[h]; !ok {
					add("%s %s: unknown fragment %s", name, id, h)
				}
				n := 0
				for _, a := range r.API {
					if a != nil && a.In.Has(h) {
						n++
					}
				}
				if n != 1 {
					add("%s %s: fragment %s has %d API variants", name, id, h, n)
				}
			}
		}
	}
	return errors.Join(errs...)
}

// Match reports whether value passes the filter as the class that offers
// the entries tests it; known is false when PHP has no Go form here.
// falsePasses: the relation's FalsePasses.
func (f Filter) Match(value string, falsePasses bool) (match, known bool) {
	if falsePasses && (value == "" || value == "0") {
		return true, true
	}
	if f.Pattern == "" {
		return false, false
	}
	if f.Unless != "" {
		re, err := regexp.Compile(f.Unless)
		if err != nil {
			return false, false
		}
		if re.MatchString(value) {
			return false, true
		}
	}
	re, err := regexp.Compile(f.Pattern)
	if err != nil {
		return false, false
	}
	return re.MatchString(value), true
}

// Admits reports whether an entry with the stored values row passes every
// filter; a field the row lacks reads as "0" (the interface fields read a
// missing element so). A filter Go decides that excludes the entry decides
// it, whatever the others are; otherwise known is false when a filter has
// no Go form.
func Admits(filters []Filter, falsePasses bool, row map[string]string) (match, known bool) {
	known = true
	for _, f := range filters {
		v, ok := row[f.Field]
		if !ok {
			v = "0"
		}
		m, k := f.Match(v, falsePasses)
		if !k {
			known = false
			continue
		}
		if !m {
			return false, true
		}
	}
	return known, known
}

// Admits: Admits with the relation's filters.
func (r Relation) Admits(row map[string]string) (match, known bool) {
	return Admits(r.Filters, r.FalsePasses, row)
}

// ApplyOther: after a write to the resource, Path activates the change in
// another service when every condition holds (none: always). Because names
// the plugin hook that ties them.
type ApplyOther struct {
	Path    string  `json:"path"`
	When    []*When `json:"when,omitempty"`
	Because string  `json:"because"`
}

// When: Field of the settings resource Resource has the value Equals.
type When struct {
	Resource string `json:"resource"`
	Field    string `json:"field"`
	Equals   string `json:"equals"`
}
