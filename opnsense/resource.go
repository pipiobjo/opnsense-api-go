// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/internal/transport"
	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Entries is an entry list (entries keyed by UUID), for example
// "unbound/settings#hosts.host".
type Entries struct{ b *bound }

// Settings is a settings model (one object), for example "unbound/settings".
type Settings struct{ b *bound }

// Entries returns the entry list with this identifier, or ErrNotAvailable.
func (c *Client) Entries(id string) (*Entries, error) {
	b, err := c.bind(id, "entries")
	if err != nil {
		return nil, err
	}
	return &Entries{b}, nil
}

// Settings returns the settings resource with this identifier, or
// ErrNotAvailable.
func (c *Client) Settings(id string) (*Settings, error) {
	b, err := c.bind(id, "settings")
	if err != nil {
		return nil, err
	}
	return &Settings{b}, nil
}

// Fields returns the raw field descriptions of the resource in the
// firewall's version, as copies. Prefer Info().Fields: it does not tie a
// consumer to the data format.
func (e *Entries) Fields() map[string]*capability.Field {
	return cloneFields(e.b.res.FieldsFor(e.b.frag))
}

// Fields returns copies of the raw field descriptions (see Entries.Fields).
func (s *Settings) Fields() map[string]*capability.Field {
	return cloneFields(s.b.res.FieldsFor(s.b.frag))
}

// Apply calls the apply endpoint of this resource and its further actions
// (Info.ApplyMore), whether or not this Client saved a change: a change saved by an earlier process (whose apply
// failed or never ran) must still be activatable. A resource without an
// apply endpoint is active when saved; then nothing is sent.
func (e *Entries) Apply(ctx context.Context) error {
	return e.b.c.applyEndpoint(ctx, e.b.activation(), true, nil)
}

// Apply calls the apply endpoint of this resource unconditionally (see
// Entries.Apply).
func (s *Settings) Apply(ctx context.Context) error {
	return s.b.c.applyEndpoint(ctx, s.b.activation(), true, nil)
}

// Entry IDs are usually UUIDs, but not always: interface assignments use
// names ("wan", "opt1"), aliases their name ("bogons"), tunables a hash.
// API keys the key in Base64 (so one or two "=" at the end). Accepted are
// letters, digits, '_', '-' and '.', not starting with a dot, about 128 characters: safe in a URL path without escaping, and no "."
// or ".." segment can be formed.
var idRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,126}(?:[A-Za-z0-9_.-]|={1,2})?$`)

// ErrBadID: an entry ID contains characters no OPNsense ID has; it never
// reaches the firewall.
var ErrBadID = errors.New("opnsense: invalid entry ID")

func checkID(id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrBadID, id)
	}
	return nil
}

// Add creates an entry and returns its UUID. If the read-back differs, the
// entry exists and the UUID is returned together with ErrNotApplied.
// A list whose add answers with values nothing shows again (Info.Once: the
// secret of an API key) is refused here; AddIssued returns them.
func (e *Entries) Add(ctx context.Context, v Values) (string, error) {
	if op := e.b.api.Operations["add"]; op != nil && len(op.Once) > 0 {
		return "", &ErrIssued{Resource: e.b.id, Once: slices.Clone(op.Once)}
	}
	id, _, err := e.add(ctx, v)
	return id, err
}

// AddIssued is Add for a list whose add answers with values that are shown this
// once (Info.Once). They are returned whenever the firewall answered with them,
// also together with an error: the entry exists then, and they are lost
// otherwise. For any other list it is Add, and the map is nil.
func (e *Entries) AddIssued(ctx context.Context, v Values) (id string, once map[string]string, err error) {
	return e.add(ctx, v)
}

func (e *Entries) add(ctx context.Context, v Values) (string, map[string]string, error) {
	b := e.b
	if err := b.writable(); err != nil {
		return "", nil, err
	}
	op, err := b.op("add")
	if err != nil {
		return "", nil, err
	}
	now, later := b.later(v, op)
	now = b.filled(now, op)
	body, sent, err := b.encode(now, op)
	if err != nil {
		return "", nil, err
	}
	if err := b.checkLater(later); err != nil {
		return "", nil, err
	}
	path, req := b.request(op, "", body)
	if len(op.Takes) > 0 {
		if path, err = b.takes(op, sent); err != nil {
			return "", nil, err
		}
		req = nil
	}
	unlock, err := b.c.lock(ctx, b.api.Model)
	if err != nil {
		return "", nil, err
	}
	defer unlock()
	// an add that answers without the uuid (gap id-not-returned, the
	// hand-written adds of older controllers): the new entry is the one
	// the search lists after it and not before; the model lock keeps this
	// client's own writes out of between
	var before []searchRow
	findNew := op.HasGap(capability.GapIDNotReturned)
	if findNew || op.Replaces != "" {
		if before, err = b.search(ctx); err != nil {
			return "", nil, err
		}
	}
	if err := b.replaces(op, before, sent); err != nil {
		return "", nil, err
	}
	if err := b.requires(ctx, op, "add", "", body, nil); err != nil {
		return "", nil, err
	}
	var resp map[string]any
	if err := b.c.post(ctx, path, req, &resp, b.activation()); err != nil {
		return "", nil, err
	}
	once := issued(op, resp)
	if err := b.result(resp, op.Answer, "add", ""); err != nil {
		return "", once, b.withNotActive(ctx, err, sent)
	}
	b.c.markPending(b.activation())
	id, _ := resp["uuid"].(string)
	if id == "" && findNew {
		b.c.forgetIDs(b.id)
		after, err := b.search(ctx)
		if err != nil {
			return "", once, err
		}
		id = newEntry(op, before, after, resp)
	}
	if b.checkID(id) != nil {
		// "saved" without a usable id: the entry was probably created
		return "", once, b.unexpected("add", "", resp)
	}
	rb := b.readBack(ctx, id, sent, op)
	unlock() // an apply can take minutes; other changes to the model need not wait
	if len(later) > 0 {
		rb = errors.Join(rb, e.Set(ctx, id, later))
	}
	return id, once, b.c.finish(ctx, b.activation(), rb)
}

// Get reads one entry; ErrNotFound if it does not exist. With an
// *ErrDecode error the decodable fields are returned as well.
func (e *Entries) Get(ctx context.Context, id string) (Values, error) {
	if err := e.b.checkID(id); err != nil {
		return nil, err
	}
	obj, order, err := e.b.exists(ctx, id, true)
	if err != nil {
		return nil, err
	}
	return e.b.decode(obj, order)
}

// GetRaw reads one entry as the firewall returns it (without the wrapper
// key), for debugging and for values the typed model does not cover.
func (e *Entries) GetRaw(ctx context.Context, id string) (map[string]any, error) {
	if err := e.b.checkID(id); err != nil {
		return nil, err
	}
	return e.b.getObject(ctx, id)
}

// Set changes the given fields of an entry; other fields keep their values.
func (e *Entries) Set(ctx context.Context, id string, v Values) error {
	b := e.b
	if err := b.writable(); err != nil {
		return err
	}
	if err := b.checkID(id); err != nil {
		return err
	}
	op, err := b.op("set")
	if err != nil {
		return err
	}
	body, sent, err := b.encode(v, op)
	if err != nil {
		return err
	}
	unlock, err := b.c.lock(ctx, b.api.Model)
	if err != nil {
		return err
	}
	defer unlock()
	// The entry must exist: for an unknown UUID OPNsense creates a new entry
	// under that UUID (seen on 26.7.9), which would silently undo a delete.
	// The model lock keeps this client's own deletes out of the gap; a
	// delete by someone else in between cannot be excluded.
	obj, order, err := b.exists(ctx, id, false)
	if err != nil {
		return err
	}
	b.unchangedRows(body, sent, obj, order)
	if err := b.complete(body, sent, op, obj, order); err != nil {
		return err
	}
	if err := b.requires(ctx, op, "set", id, body, obj); err != nil {
		return err
	}
	var resp map[string]any
	path, req := b.request(op, id, body)
	if err := b.c.post(transport.Hide(ctx, b.hidden(id)), path, req, &resp, b.activation()); err != nil {
		return err
	}
	if err := b.result(resp, op.Answer, "set", id); err != nil {
		return b.withNotActive(ctx, err, sent)
	}
	b.c.markPending(b.activation())
	rb := b.readBack(ctx, id, sent, op)
	unlock()
	return b.c.finish(ctx, b.activation(), rb)
}

// Delete removes an entry and confirms it is gone; ErrNotFound if it did
// not exist.
func (e *Entries) Delete(ctx context.Context, id string) error {
	b := e.b
	if err := b.writable(); err != nil {
		return err
	}
	if err := b.checkID(id); err != nil {
		return err
	}
	op, err := b.op("del")
	if err != nil {
		return err
	}
	unlock, err := b.c.lock(ctx, b.api.Model)
	if err != nil {
		return err
	}
	defer unlock()
	// the confirmation below searches afresh; an answer "not found"
	// returns before it, so drop what Get remembers
	b.c.forgetIDs(b.id)
	if len(op.Requires) > 0 {
		obj, err := b.getObject(ctx, id)
		if err != nil {
			return err
		}
		if err := b.requires(ctx, op, "del", id, nil, obj); err != nil {
			return err
		}
	}
	var resp map[string]any
	if err := b.c.post(transport.Hide(ctx, b.hidden(id)), b.path(op, id), nil, &resp, b.activation()); err != nil {
		return b.refusedDelete(ctx, id, err)
	}
	says := op.Answer
	if says == nil {
		says = deletedAnswer
	}
	if r, _ := resp[says.Key].(string); r == capability.NotFound {
		return ErrNotFound
	}
	if _, answered := resp[says.Key]; answered || !op.HasGap(capability.GapResultNotReturned) {
		if err := b.result(resp, says, "del", id); err != nil {
			return err
		}
	} // else: the endpoint answers nothing; the check below decides
	b.c.markPending(b.activation())
	var confirm error
	if _, _, err := b.exists(ctx, id, false); !errors.Is(err, ErrNotFound) {
		if err == nil {
			confirm = &ErrStillExists{Resource: b.id, ID: b.shown(id)}
		} else {
			confirm = fmt.Errorf("opnsense: %s %s: confirming the delete: %w", b.id, b.shown(id), err)
		}
	}
	unlock()
	return b.c.finish(ctx, b.activation(), confirm)
}

// Toggle enables or disables an entry through the resource's toggle
// operation and confirms the new state by reading the entry again
// (ErrNotApplied if it did not change). Without a target-state parameter
// the endpoint flips the state, so the current one is read first.
func (e *Entries) Toggle(ctx context.Context, id string, enabled bool) error {
	b := e.b
	if err := b.writable(); err != nil {
		return err
	}
	if err := b.checkID(id); err != nil {
		return err
	}
	op, err := b.op("toggle")
	if err != nil {
		return err
	}
	unlock, err := b.c.lock(ctx, b.api.Model)
	if err != nil {
		return err
	}
	defer unlock()
	// an unknown UUID must not be trusted either: check and read first
	obj, _, err := b.exists(ctx, id, false)
	if err != nil {
		return err
	}
	p := b.path(op, id)
	if len(op.Params) >= 2 {
		p = b.path(op, id, map[bool]string{true: "1", false: "0"}[enabled])
	} else {
		cur, ok := lookup(obj, "enabled")
		if !ok {
			return fmt.Errorf("opnsense: %s: toggle flips a state the entry does not show (no field \"enabled\")", b.id)
		}
		if s, _ := cur.(string); s == map[bool]string{true: "1", false: "0"}[enabled] {
			return nil // already in the wanted state
		}
	}
	var resp map[string]any
	if err := b.c.post(transport.Hide(ctx, b.hidden(id)), p, nil, &resp, b.activation()); err != nil {
		return err
	}
	b.c.markPending(b.activation()) // the toggle reached the firewall
	// the entry decides, not the answer
	wantWire := map[bool]string{true: "1", false: "0"}[enabled]
	var check error
	if _, has := lookup(obj, "enabled"); has {
		after, err := b.getObject(ctx, id)
		if err != nil {
			unlock()
			return b.c.finish(ctx, b.activation(), fmt.Errorf("opnsense: %s %s: reading back after the toggle: %w", b.id, id, err))
		}
		got, _ := lookup(after, "enabled")
		if s, _ := got.(string); s != wantWire {
			check = &ErrNotApplied{Resource: b.id, ID: id, Diffs: []FieldDiff{{Field: "enabled", Sent: wantWire, Got: fmt.Sprint(got)}}}
		}
	} else if r, _ := resp["result"].(string); r != map[bool]string{true: "Enabled", false: "Disabled"}[enabled] {
		// no "enabled" field to read: only the answer can tell
		check = &ErrUnexpectedAnswer{Resource: b.id, Operation: "toggle", ID: id, Answer: transport.Trunc([]byte(fmt.Sprint(resp)))}
	}
	unlock()
	return b.c.finish(ctx, b.activation(), check)
}

// List returns the IDs of all entries, in one request.
func (e *Entries) List(ctx context.Context) ([]string, error) {
	rows, err := e.b.search(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.id
	}
	return ids, nil
}

// Row is one entry as the list's search returns it.
type Row struct {
	ID string
	// Values holds the entry's fields that the search returned, decoded
	// as Get decodes them. OPNsense's standard search returns every field
	// of the entry; a controller with its own search may return fewer, so
	// a field missing here is not proof that the entry lacks it.
	// Never included: write-only fields, and fields whose stored form,
	// which the search shows, differs from what Get shows (the data marks
	// them: stored transformed, or rendered by the field type's own read
	// code into a string, such as an audit trail). Read those with Get.
	Values Values
}

// Rows returns every entry with its fields, in one request (Get per entry
// would be one request each). A field with an unexpected shape is left out
// of its row and named in an *ErrDecode, keyed "<id> <field>", which is
// returned together with all rows.
func (e *Entries) Rows(ctx context.Context) ([]Row, error) {
	rows, err := e.b.search(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Row, len(rows))
	bad := map[string]string{}
	for i, r := range rows {
		out[i] = Row{ID: r.id, Values: e.b.decodeRow(r, bad)}
	}
	return out, decodeErr(e.b.id, bad)
}

// Find returns the entries whose fields equal every value in match, in
// one search: for example the host override with a given hostname and
// domain, to find an entry a caller created before without knowing its ID,
// or to avoid creating a duplicate (OPNsense does not refuse those).
// Values are compared as the firewall stores them (encoded as Add would
// send them; lists as sets), so match takes the same values as Add. A
// field the data does not have for this version is ErrFieldNotAvailable;
// a value that could not be sent, a write-only field (never returned) or a
// transformed one (stored in another form) is ErrInvalid. Where the search
// does not show a field as Get does, that entry is read with Get. Rows and
// *ErrDecode as in Rows.
func (e *Entries) Find(ctx context.Context, match Values) ([]Row, error) {
	b := e.b
	want := make(map[string]string, len(match))
	problems := map[string]string{}
	for name, v := range match {
		f := b.res.FieldFor(name, b.frag)
		if f == nil {
			return nil, &ErrFieldNotAvailable{Resource: b.id, Field: name, Package: b.pkg, Have: b.version,
				AvailableIn: b.c.versions(b.pkg, b.fieldFragments(name))}
		}
		if f.WriteOnly {
			problems[name] = "write-only: the firewall never returns its value"
			continue
		}
		if b.transformed(name) {
			problems[name] = "stored in another form than sent (transformed); it cannot be compared"
			continue
		}
		s, err := f.Encode(v)
		if err != nil {
			problems[name] = err.Error()
			continue
		}
		want[name] = s
	}
	if len(problems) > 0 {
		return nil, &ErrInvalid{Resource: b.id, Problems: problems}
	}
	rows, err := b.search(ctx)
	if err != nil {
		return nil, err
	}
	var out []Row
	bad := map[string]string{}
	for _, r := range rows {
		ok, err := b.matches(ctx, r, want)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, Row{ID: r.id, Values: b.decodeRow(r, bad)})
		}
	}
	return out, decodeErr(b.id, bad)
}

// Get reads the settings. With an *ErrDecode error the decodable fields
// are returned as well.
func (s *Settings) Get(ctx context.Context) (Values, error) {
	obj, order, err := s.b.getObjectOrder(ctx, "")
	if err != nil {
		return nil, err
	}
	return s.b.decode(obj, order)
}

// GetRaw reads the settings as the firewall returns them (without the
// wrapper key).
func (s *Settings) GetRaw(ctx context.Context) (map[string]any, error) {
	return s.b.getObject(ctx, "")
}

// Set changes the given fields; other fields keep their values.
func (s *Settings) Set(ctx context.Context, v Values) error {
	b := s.b
	if err := b.writable(); err != nil {
		return err
	}
	op, err := b.op("set")
	if err != nil {
		return err
	}
	body, sent, err := b.encode(v, op)
	if err != nil {
		return err
	}
	unlock, err := b.c.lock(ctx, b.api.Model)
	if err != nil {
		return err
	}
	defer unlock()
	if len(op.Needs) > 0 || len(op.Sends) > 0 || b.keepsEmpty(sent) {
		obj, order, err := b.getObjectOrder(ctx, "")
		if err != nil {
			return err
		}
		if err := b.complete(body, sent, op, obj, order); err != nil {
			return err
		}
	}
	var resp map[string]any
	path, req := b.request(op, "", body)
	if err := b.c.post(ctx, path, req, &resp, b.activation()); err != nil {
		return err
	}
	if err := b.result(resp, op.Answer, "set", ""); err != nil {
		return b.withNotActive(ctx, err, sent)
	}
	b.c.markPending(b.activation())
	rb := b.readBack(ctx, "", sent, op)
	unlock()
	return b.c.finish(ctx, b.activation(), rb)
}

// ---------------------------------------------------------------- helpers

func (b *bound) op(name string) (*capability.Operation, error) {
	if b.api.Operations[name] == nil {
		return nil, &ErrNoOperation{Resource: b.id, Operation: name, Package: b.pkg, Have: b.version}
	}
	return b.api.Operations[name], nil
}

func hasMethod(op *capability.Operation, m string) bool {
	for _, x := range op.Methods {
		if strings.EqualFold(x, m) {
			return true
		}
	}
	return false
}

// getObject reads the object (entry with id, or the settings with id "")
// and returns it without wrapper; ErrNotFound for a missing entry.
func (b *bound) getObject(ctx context.Context, id string) (map[string]any, error) {
	obj, _, err := b.getObjectOrder(ctx, id)
	return obj, err
}

// getObjectOrder is getObject with the order of the selected keys of each
// selection map, by field path (capability.SelectionOrder): decoding loses
// it, and for a list field that keeps the order written it is the value.
func (b *bound) getObjectOrder(ctx context.Context, id string) (map[string]any, map[string][]string, error) {
	if b.api.Operations["get"] == nil && b.api.Operations["search"] != nil && id != "" {
		rows, err := b.search(ctx)
		if err != nil {
			return nil, nil, err
		}
		b.c.rememberIDs(b.id, rows)
		r, ok := rowOf(rows, id)
		if !ok {
			return nil, nil, ErrNotFound
		}
		return r.object(), nil, nil
	}
	obj, msg, err := b.getObjectRaw(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	order, err := capability.SelectionOrder(msg)
	if err != nil {
		return nil, nil, err
	}
	op, _ := b.op("get")
	prefix := ""
	if w := b.wrapper(op); w != "" {
		prefix = w + "."
	}
	if op.Outer != "" {
		prefix = op.Outer + "." + prefix
	}
	inner := map[string][]string{}
	for p, keys := range order {
		if rest, ok := strings.CutPrefix(p, prefix); ok {
			inner[rest] = keys
		}
	}
	return obj, inner, nil
}

// reads: the operation entries are read with, the search where there is no get.
func (b *bound) reads() *capability.Operation {
	if op := b.api.Operations["get"]; op != nil {
		return op
	}
	return b.api.Operations["search"]
}

func (b *bound) getObjectRaw(ctx context.Context, id string) (map[string]any, json.RawMessage, error) {
	op, err := b.op("get")
	if err != nil {
		return nil, nil, err
	}
	p := op.Path
	if id != "" {
		p = b.path(op, id)
	}
	var msg json.RawMessage
	if err := b.c.t.Get(transport.Hide(ctx, b.hidden(id)), p, nil, &msg); err != nil {
		return nil, nil, err
	}
	obj, err := b.unwrap(msg, id)
	return split(op, obj), msg, err
}

// unwrap decodes a get answer and returns the object below its keys.
func (b *bound) unwrap(msg json.RawMessage, id string) (map[string]any, error) {
	op, _ := b.op("get")
	var raw any
	dec := json.NewDecoder(bytes.NewReader(msg))
	dec.UseNumber() // as the transport: values are strings on the wire anyway
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("opnsense: %s: response is not the expected JSON (%d bytes): %w", b.id, len(msg), err)
	}
	root, ok := raw.(map[string]any)
	if !ok || len(root) == 0 {
		if id != "" {
			return nil, ErrNotFound // OPNsense answers [] for an unknown UUID
		}
		return nil, fmt.Errorf("opnsense: %s: empty answer", b.id)
	}
	if op.Outer != "" {
		if root, ok = root[op.Outer].(map[string]any); !ok {
			return nil, fmt.Errorf("opnsense: %s: key %q missing in the answer", b.id, op.Outer)
		}
	}
	if b.wrapper(op) == "" {
		return root, nil
	}
	inner := root[b.wrapper(op)]
	if l, isList := inner.([]any); isList && len(l) == 0 && id == "" {
		// a model without fields arrives as an empty list (os-netbird status)
		return map[string]any{}, nil
	}
	obj, ok := inner.(map[string]any)
	if !ok {
		if id != "" {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("opnsense: %s: key %q missing in the answer", b.id, b.wrapper(op))
	}
	return obj, nil
}

// exists returns the entry as get answers it, or ErrNotFound. For an
// unknown ID most controllers' get answers [], but some answer a blank
// template (os-nginx error pages on 26.7.9, partial or complete), and set
// creates a new entry under an unknown ID. Where get cannot tell
// (getDecides), the search decides. One GET in the usual case; a full
// search only for controllers that answer unknown IDs with a template.
// An answer get cannot read (some controllers answer an unknown ID
// without their outer key, os-squid's PAC entries on 26.7.9) is decided by
// the search as well: not listed is ErrNotFound, listed returns the error.
// With cached (Get only), an ID the last search listed within
// Config.ExistsCacheTTL counts as existing without a new search; an ID it
// did not list is searched afresh. Writes never use the cache: a stale
// "exists" would let Set recreate an entry deleted elsewhere.
func (b *bound) exists(ctx context.Context, id string, cached bool) (map[string]any, map[string][]string, error) {
	obj, order, err := b.getObjectOrder(ctx, id)
	if b.api.Operations["get"] == nil {
		return obj, order, err // read from the search, which decides
	}
	if (err == nil || errors.Is(err, ErrNotFound)) && b.getDecides(ctx) {
		return obj, order, err
	}
	if _, ok := b.api.Operations["search"]; !ok {
		return obj, order, err
	}
	if cached && b.c.listedRecently(b.id, id) {
		return obj, order, err
	}
	rows, serr := b.search(ctx)
	if serr != nil {
		return nil, nil, fmt.Errorf("opnsense: %s: checking that %s exists: %w", b.id, b.shown(id), serr)
	}
	b.c.rememberIDs(b.id, rows)
	if _, ok := rowOf(rows, id); ok {
		return obj, order, err
	}
	return nil, nil, ErrNotFound
}

// probeID is an ID no entry has: the nil UUID.
const probeID = "00000000-0000-0000-0000-000000000000"

// getDecides: get answers an ID that does not exist with [] (ErrNotFound),
// so an object in its answer is an entry. Measured once per entry list and
// client by reading probeID; a template in the answer, or an error, leaves
// the decision to the search. Without a search operation get decides.
func (b *bound) getDecides(ctx context.Context) bool {
	if _, ok := b.api.Operations["search"]; !ok {
		return true
	}
	b.c.mu.Lock()
	v, known := b.c.getDecides[b.id]
	b.c.mu.Unlock()
	if known {
		return v
	}
	_, err := b.getObject(ctx, probeID)
	switch {
	case errors.Is(err, ErrNotFound):
		v = true
	case err != nil:
		return false // says nothing about the controller; ask again next time
	}
	b.c.mu.Lock()
	b.c.getDecides[b.id] = v
	b.c.mu.Unlock()
	return v
}

// decodeErr is nil without problems, else an *ErrDecode.
func decodeErr(resource string, bad map[string]string) error {
	if len(bad) == 0 {
		return nil
	}
	return &ErrDecode{Resource: resource, Fields: bad}
}

// decode returns every field it can decode; fields with an unexpected
// shape are reported in *ErrDecode together with the rest. Write-only
// fields are left out (the firewall never returns their value).
func (b *bound) decode(obj map[string]any, order map[string][]string) (Values, error) {
	out, bad := b.decodeWith(func(name string) (any, bool) { return lookup(obj, name) }, order)
	return out, decodeErr(b.id, bad)
}

// decodeWith decodes every field of the resource that get returns; the
// problems are keyed by field. order: the selection order of the answer
// (getObjectOrder); nil for a search row.
func (b *bound) decodeWith(get func(string) (any, bool), order map[string][]string) (Values, map[string]string) {
	out := Values{}
	bad := map[string]string{}
	for name, f := range b.res.FieldsFor(b.frag) {
		if f.WriteOnly {
			continue
		}
		raw, ok := get(name)
		if !ok {
			continue
		}
		s, err := f.WireOrdered(raw, order[name])
		if err == nil {
			var v any
			if v, err = f.Decode(s); err == nil {
				out[name] = v
				continue
			}
		}
		bad[name] = err.Error()
	}
	return out, bad
}

// deletedAnswer is the base class's answer to a delete.
var deletedAnswer = &capability.Answer{Key: "result", Saved: "deleted", Failed: "failed"}

// result checks the answer of a mutation (operation op on entry id); a nil
// means {"result": "saved"}. A refusal is a validation error and changed nothing; any other answer
// may have changed something, so the apply endpoint is marked pending.
func (b *bound) result(resp map[string]any, a *capability.Answer, op, id string) error {
	saved, refused := a.Judge(resp)
	if saved {
		return nil
	}
	if refused {
		e := &ErrValidation{Resource: b.id, Fields: map[string]string{}}
		vals, _ := resp["validations"].(map[string]any)
		for k, msg := range vals {
			// keys are "<wrapper>.<field path>"
			if _, rest, ok := strings.Cut(k, "."); ok {
				k = rest
			}
			k = b.named(op, k)
			e.Fields[k] = transport.Trunc([]byte(fmt.Sprint(msg)))
		}
		if len(e.Fields) == 0 && !b.res.Issues() {
			e.Body = transport.Trunc([]byte(fmt.Sprint(resp)))
		}
		return e
	}
	b.c.markPending(b.activation())
	return b.unexpected(op, id, resp)
}

// unexpected: an answer nobody can interpret. That of an API key is left out, it
// can hold the secret.
func (b *bound) unexpected(op, id string, resp map[string]any) error {
	e := &ErrUnexpectedAnswer{Resource: b.id, Operation: op, ID: b.shown(id)}
	if !b.res.Issues() {
		e.Answer = transport.Trunc([]byte(fmt.Sprint(resp)))
	}
	return e
}

// uniq keeps the first occurrence of each string, in order.
func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// refusedDelete: a deletion the firewall answered with a message of its own
// (an HTTP error, so ErrOutcomeUnknown) is ErrDeleteRefused when the entry
// is still there; otherwise err as it is. A deletion sends no values, so
// the message cannot echo any.
func (b *bound) refusedDelete(ctx context.Context, id string, err error) error {
	var he *HTTPError
	if !errors.As(err, &he) || he.Message == "" {
		return err
	}
	if _, gerr := b.getObject(ctx, id); gerr != nil {
		return err // gone, or not known: the outcome stays unknown
	}
	b.c.unmarkPending(b.activation())
	return &ErrDeleteRefused{Resource: b.id, Title: he.Title, Message: he.Message}
}
