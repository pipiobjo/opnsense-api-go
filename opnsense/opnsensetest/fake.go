// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package opnsensetest is a fake OPNsense firewall for tests of consumers
// of this client (a provider, an MCP server): an HTTPS server that serves
// every settings model and entry list the capability data has for one
// core version and set of plugins, as OPNsense's generic MVC controllers
// do. It needs no VM and no network.
//
// What it does like OPNsense (recorded on test VMs, see
// docs/testing.md): values are strings on the wire; a value is stored
// converted as the data describes the field's class (limits.write,
// limits.case: capability.Field.Stored); option and relation
// fields read as selection maps listing every offered key; unknown keys
// in a write are ignored; an unknown UUID reads as []; set with an unknown
// UUID creates the entry; write-only fields read as ""; fields the
// firewall sets itself keep their value whatever is sent; a value that is
// not an option, a bad boolean, or a missing required field (from the
// contract test, RuntimeRequired) is refused with "validations".
//
// What it does not do: the field types' own validation (formats,
// ranges), custom save code, model constraints across fields. Tests that
// depend on those belong on a test VM. Hooks simulate single behaviours
// (a normalised value, a dropped value).
package opnsensetest

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Credentials the fake accepts.
const (
	Key    = "fake-key"
	Secret = "fake-secret"
)

// Config describes the firewall to fake.
type Config struct {
	Data    *capability.Set
	Core    string            // core version it reports, e.g. "26.7.10"; default: the newest release in the data
	Plugins map[string]string // installed plugins and versions
	// AllPlugins: with Plugins nil, every plugin the data has for the
	// release of Core, at the version its current composition was built
	// from (as a test VM with every plugin installed).
	AllPlugins bool
	// Interfaces offered by interface fields; default lan, wan, opt1.
	Interfaces []string
	// Normalize, if set, is applied to every value written, after the
	// conversion the data describes: what the firewall stores instead
	// (simulates a field type that converts values in a way the data does
	// not describe). Return s to keep it.
	Normalize func(resource, field, s string) string
	// Drop, if set and true for a field, makes writes of it answer
	// "saved" without storing it.
	Drop func(resource, field string) bool
	// FailApply, if set and true for an apply endpoint (e.g.
	// "/api/kea/service/reconfigure"), makes that endpoint answer
	// {"status": "failed"}: the change stays saved, not activated. It is
	// called for each apply, so a test can let a later one succeed.
	FailApply func(path string) bool
	// Fail, if set and true for a request (method and path, e.g. "POST",
	// "/api/kea/dhcpv4/del_reservation/<id>"), answers it with HTTP 500
	// without doing anything: a request the firewall failed. It is called
	// for each request, so a test can let a later one succeed.
	Fail func(method, path string) bool
	// Lose, if set and true for a request, does it and then answers HTTP
	// 502 instead of the result: a change whose answer was lost on the way
	// (ErrOutcomeUnknown). Called for each request.
	Lose func(method, path string) bool
	// Raise, if set and true for a request, does it and then answers HTTP
	// 500 with a message of its own: OPNsense's code raised an exception
	// after the change was saved. Called for each request.
	Raise func(method, path string) bool
	// Refuse, if set and true for a request, answers {"result": "failed"}
	// without doing anything: a write the firewall refused (a validation
	// the data does not describe). Called for each request.
	Refuse func(method, path string) bool
	// Starts, if set, says whether the nth activation with the switch on starts
	// the service behind it; default: always. The answer is "ok" either way, as
	// on 25.7 and 26.1.
	Starts func(path string, n int) bool
}

// Firewall is a running fake.
type Firewall struct {
	t        testing.TB
	srv      *httptest.Server
	cfg      Config
	mu       sync.Mutex
	routes   []route
	res      map[string]*store // resource id -> data
	next     int
	stamp    int // writes so far: the value of computed fields
	filled   int // values made up for fields left empty (the data's empty_filled)
	calls    []string
	requests []Request
	services map[string]*service // by activation
	actions  map[string]*capability.Action
	apply    map[string]int
	// onApply: effects of a deletion that its apply endpoint does (in_use apply)
	onApply map[string][]func()
}

// store holds one resource's data: values as wire strings by field path.
type store struct {
	id       string
	res      *capability.Resource
	api      *capability.API
	fields   map[string]*capability.Field
	required map[string]bool // RuntimeRequired from the contract test
	settings map[string]string
	entries  map[string]map[string]string
	order    []string // entry ids in creation order
	key      string   // the field that names the entries (Operation.Key)
	// held: for a list whose writes wait for its apply (API.Staged), the
	// entries as other resources see them until then: a new entry with the
	// fields the add stores, a changed one with its old values but those
	// the set stores, a deleted one as it was (nil: shown as written)
	held map[string]map[string]string
}

// staged: writes to the entries wait for the apply (the data's api.staged).
func (st *store) staged() bool { return st.api.Staged != nil }

// hold records what other resources see of entry id after a write, as
// the data says the list stores at once (stores; all of them unknown: none).
func (st *store) hold(id string, before, after map[string]string, stores []string) {
	if st.held == nil {
		st.held = map[string]map[string]string{}
	}
	seen, ok := st.held[id]
	if !ok {
		seen = cloneMap(before) // nil for a new entry
	}
	if seen == nil {
		seen = map[string]string{}
	}
	for _, k := range stores {
		if v, ok := after[k]; ok {
			seen[k] = v
		}
	}
	st.held[id] = seen
}

// shown: entry id as other resources see it now, and whether they see it.
func (st *store) shown(id string) (map[string]string, bool) {
	if e, ok := st.held[id]; ok {
		return e, true
	}
	e, ok := st.entries[id]
	return e, ok
}

type route struct {
	method, path string
	prefix       bool // path + "/" + params
	st           *store
	op           string
	// the values this endpoint sets itself (an add of a family of entries,
	// as bind's addPrimaryDomain sets type "primary"); a family's search
	// lists only the entries that have its add's values
	forced, filter map[string]string
	// the fields this endpoint fills itself (Operation.Computed, d_nat's
	// updated.time on 26.1): a new value on each write
	computed []string
	// noID: this add answers without the new entry's uuid (the data's gap
	// id-not-returned), as OPNsense's hand-written adds do
	noID bool
	// answer: how this write says that it stored (nil: "saved")
	answer *capability.Answer
}

// saved and refused are this write's answers, as the data describes them.
func (r route) saved() map[string]any {
	a := r.answer
	if a == nil {
		return map[string]any{"result": "saved"}
	}
	if a.Saved == "" {
		return map[string]any{a.Key: "OK"} // the output of a service, which the data does not fix
	}
	return map[string]any{a.Key: a.Saved}
}

func (r route) refused(bad map[string]string) map[string]any {
	if r.answer == nil {
		return map[string]any{"result": "failed", "validations": bad}
	}
	if r.answer.Error != "" {
		return map[string]any{r.answer.Error: fmt.Sprint(bad)}
	}
	return map[string]any{r.answer.Key: r.answer.Failed, "validations": bad}
}

// New starts a fake with the resources of the given versions and stops it
// when the test ends.
func New(t testing.TB, cfg Config) *Firewall {
	t.Helper()
	if cfg.Data == nil {
		t.Fatal("opnsensetest: Config.Data is required")
	}
	if cfg.Core == "" {
		cfg.Core = newestRelease(cfg.Data)
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = []string{"lan", "wan", "opt1"}
	}
	if cfg.Plugins == nil && cfg.AllPlugins {
		cfg.Plugins = ReleasePlugins(cfg.Data, cfg.Core)
	}
	rs, err := cfg.Data.Resolve(cfg.Core, cfg.Plugins, capability.AssumeNewestInSeries)
	if err != nil {
		t.Fatalf("opnsensetest: %v", err)
	}
	f := &Firewall{t: t, cfg: cfg, res: map[string]*store{}, apply: map[string]int{}, onApply: map[string][]func(){}, services: map[string]*service{}, actions: map[string]*capability.Action{}}
	lists := map[string]*store{} // model class and item path -> the store families share
	for pkg, r := range rs.Packages {
		doc := cfg.Data.Docs[pkg]
		if doc == nil || r.Fragment == "" {
			continue
		}
		for p, variants := range doc.Actions {
			for _, a := range variants {
				if (capability.In{Hashes: a.In}).Has(r.Fragment) {
					f.actions[p] = a
					if a.Service != nil {
						f.services[p] = &service{Service: a.Service}
					}
				}
			}
		}
		for id, res := range doc.Resources {
			if !res.Available(r.Fragment) {
				continue
			}
			api := res.APIFor(r.Fragment)
			if api == nil {
				continue
			}
			st := &store{id: id, res: res, api: api, fields: res.FieldsFor(r.Fragment), required: map[string]bool{}, entries: map[string]map[string]string{}}
			list := strings.ToLower(api.Model) + "#" + api.ModelPath
			if shared, ok := lists[list]; ok && res.Kind != "settings" {
				st = shared // families of one entry list: one set of entries
			} else if res.Kind != "settings" {
				lists[list] = st
			}
			// required as the contract test found it for this fragment
			v := res.Verified[r.Fragment]
			if v != nil && v.SameDefinitionAs != "" {
				v = res.Verified[v.SameDefinitionAs]
			}
			if v != nil {
				for _, name := range v.RuntimeRequired {
					st.required[name] = true
				}
			}
			if res.Kind == "settings" {
				st.settings = st.blank()
			}
			f.res[id] = st
			var filter map[string]string
			if add := api.Operations["add"]; add != nil && res.Family != "" {
				filter = add.Forced
			}
			for name, op := range api.Operations {
				st.key = cmp.Or(st.key, op.Key)
				for _, m := range op.Methods {
					rt := route{method: strings.ToUpper(m), path: op.Path, prefix: len(op.Params) > 0 || len(op.Takes) > 0, st: st, op: name, forced: op.Forced, computed: op.Computed, noID: op.HasGap(capability.GapIDNotReturned), answer: op.Answer}
					if name == "search" {
						rt.filter = filter
					}
					f.routes = append(f.routes, rt)
				}
			}
		}
	}
	// longest paths first, exact before prefix: /getSubnet must not catch /getSubnetX
	sort.SliceStable(f.routes, func(i, j int) bool { return len(f.routes[i].path) > len(f.routes[j].path) })
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.EnableHTTP2 = true
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// ReleasePlugins: the plugins of the release of core in the data (its
// current composition), with the version each was built from; the
// plugins a test VM with every plugin of that release has. The core
// ("opnsense") is not one of them.
func ReleasePlugins(d *capability.Set, core string) map[string]string {
	rel := core
	if i := strings.IndexAny(rel, "_p"); i > 0 {
		rel = rel[:i]
	}
	out := map[string]string{}
	for _, r := range d.Catalog.Releases {
		if r.Release != rel {
			continue
		}
		for _, c := range r.Compositions {
			if c.ID != r.Current {
				continue
			}
			for pkg, frag := range c.Fragments {
				doc := d.Docs[pkg]
				if pkg == "opnsense" || doc == nil {
					continue
				}
				if f, ok := doc.Fragments[frag]; ok && len(f.Versions) > 0 {
					out[pkg] = f.Versions[len(f.Versions)-1]
				}
			}
		}
	}
	return out
}

func newestRelease(d *capability.Set) string {
	var rels []string
	for _, r := range d.Catalog.Releases {
		rels = append(rels, r.Release)
	}
	slices.SortFunc(rels, capability.CompareVersions)
	if len(rels) == 0 {
		return ""
	}
	return rels[len(rels)-1]
}

// URL is the base URL of the fake (https://127.0.0.1:port).
func (f *Firewall) URL() string { return f.srv.URL }

// Pin is the SHA-256 of the fake's self-signed certificate, for TLS.PinSHA256.
func (f *Firewall) Pin() string {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// Core is the version the fake reports.
func (f *Firewall) Core() string { return f.cfg.Core }

// Calls lists "METHOD path" of every request so far.
func (f *Firewall) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Applied counts the successful calls of an apply endpoint.
func (f *Firewall) Applied(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.apply[path]
}

// Entries returns the stored entries of a list (id -> field -> wire value).
func (f *Firewall) Entries(resource string) map[string]map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.res[resource]
	if st == nil {
		return nil
	}
	out := map[string]map[string]string{}
	for id, e := range st.entries {
		out[id] = cloneMap(e)
	}
	return out
}

// Settings returns the stored values of a settings model.
func (f *Firewall) Settings(resource string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st := f.res[resource]; st != nil {
		return cloneMap(st.settings)
	}
	return nil
}

// Change sets a stored value as someone else would (a change made outside
// the client); id is "" for settings.
func (f *Firewall) Change(resource, id, field, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.res[resource]
	if st == nil {
		f.t.Fatalf("opnsensetest: no resource %s", resource)
	}
	if id == "" {
		st.settings[field] = value
		return
	}
	if st.entries[id] == nil {
		f.t.Fatalf("opnsensetest: %s has no entry %s", resource, id)
	}
	st.entries[id][field] = value
}

// Remove deletes an entry as someone else would.
func (f *Firewall) Remove(resource, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st := f.res[resource]; st != nil {
		delete(st.entries, id)
		st.order = slices.DeleteFunc(st.order, func(x string) bool { return x == id })
	}
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// blank is a new object: every field at its default.
func (st *store) blank() map[string]string {
	out := map[string]string{}
	for name, fl := range st.fields {
		out[name] = ""
		if fl.Default != nil {
			out[name] = *fl.Default
		}
	}
	return out
}

func (f *Firewall) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if k, s, ok := r.BasicAuth(); !ok || k != Key || s != Secret {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"status":401,"message":"Authentication Failed"}`)
		return
	}
	if r.Method == http.MethodGet && r.Header.Get("Content-Type") != "" {
		w.WriteHeader(http.StatusBadRequest) // as OPNsense's web server
		return
	}
	if f.cfg.Fail != nil && f.cfg.Fail(r.Method, r.URL.Path) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"errorMessage":"failed by the test"}`)
		return
	}
	var body map[string]any
	if r.Method == http.MethodPost && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	f.requests = append(f.requests, Request{r.Method, r.URL.Path, body})
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	p := r.URL.Path
	switch p {
	case "/api/core/firmware/status":
		reply(map[string]any{"product": map[string]any{"product_version": f.cfg.Core}})
		return
	case "/api/core/firmware/info":
		pkgs := []map[string]string{{"name": "opnsense", "version": f.cfg.Core, "installed": "1"}}
		plugins := []map[string]string{}
		for n, v := range f.cfg.Plugins {
			plugins = append(plugins, map[string]string{"name": n, "version": v, "installed": "1"})
		}
		reply(map[string]any{"product_version": f.cfg.Core, "product_id": "opnsense", "package": pkgs, "plugin": plugins})
		return
	}
	for _, rt := range f.routes {
		if rt.method != r.Method {
			continue
		}
		var arg string
		switch {
		case p == rt.path:
		case rt.prefix && strings.HasPrefix(p, rt.path+"/"):
			arg = strings.TrimPrefix(p, rt.path+"/")
		default:
			continue
		}
		if f.cfg.Refuse != nil && f.cfg.Refuse(r.Method, r.URL.Path) {
			reply(map[string]any{"result": "failed", "validations": map[string]string{}})
			return
		}
		if by := f.referrers(rt, arg); len(by) > 0 {
			// as OPNsense's delBase: refused before anything is deleted
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errorTitle":   fmt.Sprintf("Item %s {%s} in use by:", rt.st.api.ModelPath, entryName(rt.st.entries[arg], arg)),
				"errorMessage": strings.Join(by, "\n") + "\n",
				"errorLevel":   "error",
			})
			return
		}
		out := f.handle(rt, arg, body)
		if f.cfg.Lose != nil && f.cfg.Lose(r.Method, r.URL.Path) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if f.cfg.Raise != nil && f.cfg.Raise(r.Method, r.URL.Path) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errorMessage":"raised by the test after the change"}`)
			return
		}
		reply(out)
		return
	}
	if out, ok := f.serveService(r); ok {
		reply(out)
		return
	}
	for _, st := range f.res {
		other := slices.ContainsFunc(st.api.ApplyOthers, func(o *capability.ApplyOther) bool { return o.Path == p })
		if (st.api.Apply == p || slices.Contains(st.api.ApplyMore, p) || other) && r.Method == http.MethodPost {
			if f.cfg.FailApply != nil && f.cfg.FailApply(p) {
				reply(map[string]any{"status": "failed"})
				return
			}
			f.apply[p]++
			for _, do := range f.onApply[p] {
				do()
			}
			delete(f.onApply, p)
			for _, held := range f.res {
				if held.staged() && held.api.Apply == p {
					held.held = nil // the queued writes are stored now
				}
			}
			f.activate(p)
			reply(f.activated(p))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprint(w, `{"errorMessage":"Endpoint not found"}`)
}

func (f *Firewall) handle(rt route, arg string, body map[string]any) any {
	st := rt.st
	if add, set := st.api.Operations["add"], st.api.Operations["set"]; (rt.op == "add" || rt.op == "set") && add != nil && set != nil && add.Path == set.Path && st.settings == nil {
		// one endpoint for both: it is an update when the request names an entry
		id, _ := body[set.IDField].(string)
		rt.op = map[bool]string{true: "add", false: "set"}[arg == "" && id == ""]
		rt.noID = st.api.Operations[rt.op].HasGap(capability.GapIDNotReturned)
	}
	op := st.api.Operations[rt.op]
	wrapper := op.Wrapper
	if wrapper == "" {
		wrapper = st.api.Wrapper
	}
	wrap := func(obj map[string]any) any {
		out := joined(op, obj)
		if wrapper != "" {
			out = map[string]any{wrapper: obj}
		}
		if op.Outer != "" {
			return map[string]any{op.Outer: out}
		}
		return out
	}
	switch rt.op {
	case "get":
		if st.settings != nil {
			return wrap(f.render(st, st.settings))
		}
		if arg == "" {
			return wrap(f.render(st, st.blank()))
		}
		e := st.entries[arg]
		if e == nil {
			return []any{}
		}
		return wrap(f.render(st, e))
	case "search":
		if op.Map {
			all := st.searchMap(op)
			if op.Wrapper != "" { // its own only
				return map[string]any{op.Wrapper: all}
			}
			return all
		}
		rows := []map[string]any{}
	entries:
		for _, id := range st.order {
			for k, v := range rt.filter {
				if st.entries[id][k] != v {
					continue entries
				}
			}
			row := map[string]any{"uuid": id}
			if st.key != "" {
				row = map[string]any{}
			}
			for k, v := range st.entries[id] {
				if !st.fields[k].WriteOnly {
					row[k] = v
				}
				if st.fields[k].Rows != nil && v != "" {
					// the search shows the ids the objects are stored
					// under, not the objects
					var objs []any
					_ = json.Unmarshal([]byte(v), &objs)
					ids := make([]string, len(objs))
					for i := range objs {
						ids[i] = fmt.Sprintf("%s-%d", id, i+1)
					}
					row[k] = strings.Join(ids, ",")
				}
			}
			rows = append(rows, row)
		}
		return map[string]any{"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1}
	case "set", "add":
		in := taken(op, object(op, wrapper, body))
		switch {
		case st.api.NotStored:
			return rt.saved() // kept in memory only
		case len(op.Takes) > 0:
			return f.issue(st, op, arg)
		case op.Map:
			st.setMap(op, in)
			return rt.saved()
		case op.IDField != "":
			arg, _ = in[op.IDField].(string)
			in = mapsWithout(in, op.IDField)
		}
		if st.key != "" && st.entries[arg] == nil {
			return map[string]any{"result": "failed"}
		}
		vals := map[string]string{}
		flatten("", in, vals)
		var target, before map[string]string
		creating := rt.op == "add"
		switch {
		case st.settings != nil:
			target, before = cloneMap(st.settings), st.settings
		case creating:
			target = st.blank()
		case st.entries[arg] == nil:
			// OPNsense creates the entry under the unknown UUID
			target = st.blank()
			creating = true
		default:
			target, before = cloneMap(st.entries[arg]), st.entries[arg]
		}
		for k, v := range vals {
			fl := st.fields[k]
			if fl == nil || fl.ServerSet || fl.Volatile {
				continue // unknown keys and server-set fields: ignored
			}
			if f.cfg.Drop != nil && f.cfg.Drop(st.id, k) {
				continue
			}
			v = fl.Stored(v) // as the data says the field's class converts it
			if f.cfg.Normalize != nil {
				v = f.cfg.Normalize(st.id, k, v)
			}
			target[k] = v
		}
		for k, fl := range st.fields {
			_, sent := vals[k]
			if fl.EmptyFilled && target[k] == "" && (sent || creating) && (f.cfg.Drop == nil || !f.cfg.Drop(st.id, k)) {
				f.filled++
				target[k] = strconv.Itoa(f.filled)
			}
		}
		if !creating {
			for _, k := range op.Needs {
				if _, sent := vals[k]; !sent && st.fields[k] != nil {
					target[k] = "" // read from the request, so it is lost
				}
			}
		}
		for k, v := range rt.forced {
			target[k] = v // the endpoint's own values win, as in OPNsense
		}
		f.stamp++
		for _, k := range rt.computed {
			if before != nil && st.res.Issues() {
				target[k] = before[k] // a value sent is ignored
				continue
			}
			// as a timestamp: another value on each write; free-form
			// fields only, the value would not be a valid option or boolean
			if fl := st.fields[k]; fl != nil && fl.ReadShape != "select" && fl.Type != "BooleanField" {
				target[k] = strconv.Itoa(1767225600 + f.stamp)
			}
		}
		if bad := f.validate(st, target, before, creating, wrapper); len(bad) > 0 {
			return rt.refused(bad)
		}
		switch {
		case st.settings != nil:
			st.settings = target
			return rt.saved()
		case rt.op == "add":
			f.next++
			id := fmt.Sprintf("00000000-0000-4000-8000-%012d", f.next)
			st.entries[id] = target
			st.order = append(st.order, id)
			if st.staged() {
				st.hold(id, nil, target, st.api.Staged.AddStores)
			}
			if rt.noID {
				return rt.saved()
			}
			ans := rt.saved()
			ans["uuid"] = id
			return ans
		default:
			if st.entries[arg] == nil {
				st.order = append(st.order, arg)
			}
			if st.staged() {
				st.hold(arg, before, target, st.api.Staged.SetStores)
			}
			st.entries[arg] = target
			return rt.saved()
		}
	case "del":
		if st.entries[arg] == nil {
			return map[string]any{"result": capability.NotFound}
		}
		if st.staged() {
			st.hold(arg, st.entries[arg], nil, nil) // offered until the apply
		}
		delete(st.entries, arg)
		st.order = slices.DeleteFunc(st.order, func(x string) bool { return x == arg })
		if rt.answer != nil {
			return rt.saved()
		}
		return map[string]any{"result": "deleted"}
	case "toggle":
		id, enabled, _ := strings.Cut(arg, "/")
		e := st.entries[id]
		if e == nil {
			return map[string]any{"result": "not found"}
		}
		switch {
		case enabled != "":
			e["enabled"] = enabled
		case e["enabled"] == "1":
			e["enabled"] = "0"
		default:
			e["enabled"] = "1"
		}
		return map[string]any{"result": map[bool]string{true: "Enabled", false: "Disabled"}[e["enabled"] == "1"], "changed": true}
	}
	return map[string]any{"result": "failed", "message": "operation " + rt.op + " not faked"}
}

// validate checks what OPNsense checks generically: booleans, static
// options, offered values, and on create the fields the contract test
// found required. Like OPNsense (BaseModel::performValidation) it checks
// only the fields a write changes against before, every field of a new
// entry: a stored value that is no longer valid (os-tor's log level
// default) does not block a write of another field. Messages are keyed
// "<wrapper>.<field>" as OPNsense does.
func (f *Firewall) validate(st *store, v, before map[string]string, creating bool, wrapper string) map[string]string {
	bad := map[string]string{}
	for name, fl := range st.fields {
		s := v[name]
		key := wrapper + "." + name
		if !creating && s == before[name] {
			continue
		}
		switch {
		case s == "" && creating && st.required[name]:
			bad[key] = "A value is required."
		case s == "":
		case fl.Type == "BooleanField" && s != "0" && s != "1":
			bad[key] = "Value should be a boolean (0,1)."
		case fl.Rows != nil:
			// a member that refers to an entry or an option must name one
			// the firewall has (os-nginx's SNI map: an upstream)
			var objs []map[string]string
			if json.Unmarshal([]byte(s), &objs) != nil {
				bad[key] = "Not a list of objects."
				continue
			}
			for i, obj := range objs {
				for m, mf := range fl.Rows.Fields {
					if offered := f.offered(mf); offered != nil && !slices.Contains(offered, obj[m]) {
						bad[key] = fmt.Sprintf("Object %d: %s %s not in list.", i+1, m, obj[m])
					}
				}
			}
		case fl.ReadShape == "select":
			offered := f.offers(st, name, fl)
			if offered == nil {
				continue // nothing known to check against
			}
			for _, k := range split(s, fl.Separator()) {
				if !slices.Contains(offered, k) {
					bad[key] = fmt.Sprintf("Option %s not in list.", k)
				}
			}
		}
	}
	return bad
}

// offered lists the keys a select field offers now: its static options
// when the data says they are complete, the entries of the lists it
// relates to that pass the relation's filters (a filter without a Go
// pattern passes: the fake cannot decide it; a list whose writes wait for
// its apply as other resources see it), and for a relation to the
// interface assignments the configured interfaces besides (the fake keeps
// them as no entries); nil if the fake does not know (options the
// firewall decides at run time, as os-tor's log levels, or entries of a
// list the fake does not serve). For the select answer of a field whose
// values only the firewall knows (certificates, configd actions) see
// sampled.
func (f *Firewall) offered(fl *capability.Field) []string {
	if len(fl.Options) > 0 && fl.StaticOptions() {
		out := make([]string, 0, len(fl.Options))
		for _, o := range fl.Options {
			out = append(out, o.Value)
		}
		return out
	}
	if len(fl.Relations) == 0 {
		if strings.Contains(fl.Type, "Interface") {
			return f.cfg.Interfaces
		}
		return nil
	}
	var out []string
	known := false
	add := func(id string) {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	for _, rel := range fl.Relations {
		if strings.EqualFold(rel.Source, "OPNsense.Interfaces.NetworkInterface") && rel.Items == "interface" {
			known = true
			for _, i := range f.cfg.Interfaces {
				add(i)
			}
		}
		for _, st := range f.res {
			// PHP class names are case-insensitive: the relation may name
			// OPNsense.quagga.ospf for the model OPNsense\Quagga\OSPF
			if !strings.EqualFold(strings.ReplaceAll(st.api.Model, `\`, "."), rel.Source) || st.api.ModelPath != rel.Items {
				continue
			}
			known = true
			ids := slices.Clone(st.order)
			for _, id := range slices.Sorted(maps.Keys(st.held)) {
				if !slices.Contains(ids, id) {
					ids = append(ids, id) // deleted, not applied yet
				}
			}
			for _, id := range ids {
				e, _ := st.shown(id)
				if !passes(rel, e) {
					continue
				}
				// a relation with a key names the entry by that field (an
				// assignment's device by the gif's gifif), with its prefix
				// and suffix; an entry without the key is not offered
				switch {
				case rel.Key == "":
					add(id)
				case e[rel.Key] != "":
					add(rel.Prefix + e[rel.Key] + rel.Suffix)
				}
			}
		}
	}
	if !known {
		return nil
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// passes reports whether an entry passes the relation's filters as
// OPNsense tests them (capability.Admits: a missing field reads as "0");
// a filter without a Go form counts as passed: the fake cannot decide it.
func passes(rel capability.Relation, entry map[string]string) bool {
	for _, x := range rel.Filters {
		if m, known := capability.Admits([]capability.Filter{x}, rel.FalsePasses, entry); known && !m {
			return false
		}
	}
	return true
}

// offers: what field name of the resource offers now (offered), and for a
// field whose values only the firewall decides, the sampled ones.
func (f *Firewall) offers(st *store, name string, fl *capability.Field) []string {
	if keys := f.offered(fl); keys != nil {
		return keys
	}
	if fl.OfferedOnly() {
		if keys := sampled(st, name); len(keys) > 0 {
			return keys
		}
	}
	return nil
}

// sampled: the values of field name in the contract test's samples of the
// resource, which a real firewall offered and accepted; the fake offers
// them where it knows no other (a certificate, a configd action).
func sampled(st *store, name string) []string {
	var out []string
	for _, v := range st.res.Verified {
		if v == nil || v.Sample == nil {
			continue
		}
		raw, ok := samplePath(v.Sample, name)
		s, isStr := raw.(string)
		if !ok || !isStr || s == "" {
			continue
		}
		fl := st.fields[name]
		for _, k := range split(s, fl.Separator()) {
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

func samplePath(m map[string]any, path string) (any, bool) {
	head, rest, nested := strings.Cut(path, ".")
	v, ok := m[head]
	if !ok || !nested {
		return v, ok
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	return samplePath(sub, rest)
}

// render turns stored values into a get answer: nested objects, select
// fields as maps of every offered key with "selected".
func (f *Firewall) render(st *store, v map[string]string) map[string]any {
	out := map[string]any{}
	for name, fl := range st.fields {
		s := v[name]
		if fl.WriteOnly || fl.Volatile {
			s = ""
		}
		var val any = s
		if fl.Rows != nil {
			// get shows the objects
			var objs []any
			if s != "" && json.Unmarshal([]byte(s), &objs) == nil {
				val = objs
			}
		}
		if fl.ReadShape == "select" {
			sel := map[string]bool{}
			for _, k := range split(s, fl.Separator()) {
				sel[k] = true
			}
			keys := f.offers(st, name, fl)
			for k := range sel {
				if !slices.Contains(keys, k) {
					keys = append(keys, k)
				}
			}
			m := map[string]any{}
			for _, k := range keys {
				m[k] = map[string]any{"value": k, "selected": map[bool]int{true: 1, false: 0}[sel[k]]}
			}
			val = m
		}
		setPath(out, name, val)
	}
	return out
}

func split(s, sep string) []string {
	if s == "" {
		return nil
	}
	if sep == "" {
		return []string{s}
	}
	return strings.Split(s, sep)
}

func setPath(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		child, ok := m[p].(map[string]any)
		if !ok {
			child = map[string]any{}
			m[p] = child
		}
		m = child
	}
	m[parts[len(parts)-1]] = v
}

// flatten turns a nested request body into dotted field paths.
func flatten(prefix string, in map[string]any, out map[string]string) {
	for k, v := range in {
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		switch x := v.(type) {
		case map[string]any:
			flatten(p, x, out)
		case nil:
			out[p] = ""
		case []any:
			// a list of objects (os-nginx): kept as its JSON text, which
			// is how OPNsense stores it
			b, _ := json.Marshal(x)
			out[p] = string(b)
		default:
			out[p] = fmt.Sprint(x)
		}
	}
}

func mapsWithout(m map[string]any, key string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}

// referrers: for a deletion, what the data says the firewall does with the
// entries whose relation field holds the entry to delete (in_use of the
// delete, an effect per field, the effect with other values in the field
// where it differs): entries of a field with effect deleted are deleted,
// those with effect cleared lose the entry from the field (before the
// check, as the delete's own code does; with apply only when the delete's
// apply endpoint is called), those of a field with effect refused are
// returned as OPNsense names them when it refuses the deletion ("<model> -
// <description> {<model>.<list>.<id>}"); kept, and fields the data does
// not name, are left as they are.
func (f *Firewall) referrers(rt route, arg string) []string {
	if rt.op != "del" || rt.st == nil || rt.st.entries[arg] == nil {
		return nil
	}
	u := rt.st.api.Operations["del"].Uses()
	if u == nil {
		return nil
	}
	model := strings.ReplaceAll(rt.st.api.Model, `\`, ".")
	short := func(m string) string { return m[strings.LastIndex(m, `\`)+1:] }
	var by []string
	var effects []func()
	for _, st := range f.res {
		items := st.api.ModelPath
		if st.settings != nil {
			items = ""
		}
		for name, fl := range st.fields {
			for _, rel := range fl.Relations {
				if !strings.EqualFold(rel.Source, model) || rel.Items != rt.st.api.ModelPath {
					continue
				}
				fe, ok := u.Effect(st.api.Model, items, name)
				if !ok {
					continue
				}
				for _, id := range slices.Clone(st.order) {
					held := strings.Split(st.entries[id][name], ",")
					if !slices.Contains(held, arg) {
						continue
					}
					switch fe.For(len(held)) {
					case capability.EffectRefused:
						by = append(by, fmt.Sprintf("%s - %s {%s.%s.%s}", short(st.api.Model), entryName(st.entries[id], id), short(st.api.Model), st.api.ModelPath, id))
					case capability.EffectDeleted:
						effects = append(effects, func() {
							delete(st.entries, id)
							st.order = slices.DeleteFunc(st.order, func(x string) bool { return x == id })
						})
					case capability.EffectCleared:
						effects = append(effects, func() {
							if e := st.entries[id]; e != nil {
								e[name] = strings.Join(slices.DeleteFunc(strings.Split(e[name], ","), func(x string) bool { return x == arg }), ",")
							}
						})
					}
					if fe.Apply && len(effects) > 0 {
						f.onApply[rt.st.api.Apply] = append(f.onApply[rt.st.api.Apply], effects[len(effects)-1])
						effects = effects[:len(effects)-1]
					}
				}
			}
		}
	}
	if len(by) == 0 {
		for _, do := range effects {
			do()
		}
	}
	sort.Strings(by)
	return by
}

// entryName: what OPNsense names an entry in its messages, its description,
// descr or name, else its ID.
func entryName(e map[string]string, id string) string {
	for _, f := range []string{"description", "descr", "name"} {
		if e[f] != "" {
			return e[f]
		}
	}
	return id
}
