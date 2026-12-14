// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Entry IDs that are not UUIDs never reach the firewall: no path tricks,
// no empty ID that would address the blank template.
func TestBadIDsAreRefused(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	before := len(f.calls)
	for _, id := range []string{"", "..", ".", ".hidden", "a/b", "../../core/firmware/poweroff", "00000000-0000-4000-8000-00000000000%", " 00000000-0000-4000-8000-000000000001", "a?b", strings.Repeat("a", 129)} {
		if _, err := n.Get(ctx, id); !errors.Is(err, ErrBadID) {
			t.Errorf("Get(%q): %v", id, err)
		}
		if err := n.Set(ctx, id, Values{"description": "x"}); !errors.Is(err, ErrBadID) {
			t.Errorf("Set(%q): %v", id, err)
		}
		if err := n.Delete(ctx, id); !errors.Is(err, ErrBadID) {
			t.Errorf("Delete(%q): %v", id, err)
		}
		if err := n.Toggle(ctx, id, true); !errors.Is(err, ErrBadID) {
			t.Errorf("Toggle(%q): %v", id, err)
		}
	}
	if len(f.calls) != before {
		t.Errorf("requests were sent: %v", f.calls[before:])
	}
}

// A write that is saved while an apply runs must stay pending (possible
// with Config.ParallelWrites).
func TestApplyKeepsWritesDuringTheCall(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.ParallelWrites = true })
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.Settings("quagga/ospfsettings")
	if err := s.Set(ctx, Values{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	f.applyGate, f.applyStart = make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	var applyErr error
	wg.Add(1)
	go func() { defer wg.Done(); applyErr = c.Apply(ctx) }()
	<-f.applyStart // reconfigure is running
	if err := s.Set(ctx, Values{"costreference": int64(100)}); err != nil {
		t.Fatal(err)
	}
	close(f.applyGate)
	wg.Wait()
	if applyErr != nil {
		t.Fatal(applyErr)
	}
	if p := c.Pending(); len(p) != 1 {
		t.Fatalf("the write during the apply was dropped: pending %v", p)
	}
	f.applyGate = nil
	if err := s.Apply(ctx); err != nil || len(c.Pending()) != 0 || f.applied != 2 {
		t.Errorf("second apply: %v, pending %v, applied %d", err, c.Pending(), f.applied)
	}
}

func TestApplyNeedsAnExplicitOK(t *testing.T) {
	ctx := context.Background()
	for _, answer := range []map[string]any{{"status": "failed"}, {}, {"result": "saved"}, {"status": "Error (1)"}} {
		f := newFake(t)
		f.applyAnswer = answer
		c := mustConnect(t, f)
		s, _ := c.Settings("quagga/ospfsettings")
		_ = s.Set(ctx, Values{"enabled": true})
		var ae *ErrApply
		if err := c.Apply(ctx); !errors.As(err, &ae) {
			t.Errorf("apply answer %v: %v", answer, err)
		}
		if len(c.Pending()) != 1 {
			t.Errorf("a failed apply must stay pending (answer %v)", answer)
		}
	}
}

func TestDetectionWithoutFirmwarePrivilege(t *testing.T) {
	f := newFake(t)
	f.infoStatus = http.StatusForbidden
	c := mustConnect(t, f)
	inst := c.Instance()
	if inst.Core != "26.7.9_3" || len(inst.Plugins) != 0 || !strings.Contains(strings.Join(inst.Warnings, "|"), "plugin list not available") {
		t.Errorf("fallback: %+v", inst)
	}
	if _, err := c.Entries(neighbors); err == nil {
		t.Error("without the plugin list, plugin resources are not available")
	}
	f2 := newFake(t)
	f2.infoStatus = http.StatusUnauthorized
	if _, err := connect(t, f2); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("401 must not fall back: %v", err)
	}
}

func TestOneOddFieldDoesNotHideTheOthers(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "x"})
	if err != nil {
		t.Fatal(err)
	}
	f.oddField = "priority"
	v, err := n.Get(ctx, id)
	var de *ErrDecode
	if !errors.As(err, &de) || de.Fields["priority"] == "" || v["description"] != "x" || v["address"] != "192.0.2.10" {
		t.Errorf("decode: %v %#v", err, v)
	}
	if _, has := v["priority"]; has {
		t.Error("the odd field must not be returned with a guessed value")
	}
}

func TestDeleteIsConfirmed(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, _ := n.Add(ctx, Values{"address": "192.0.2.10"})
	f.delKeeps = true
	if err := n.Delete(ctx, id); err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Errorf("delete that did not delete: %v", err)
	}
}

func TestListPagesAndGetOnlySearch(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.searchPage = 1
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	for i := 0; i < 3; i++ {
		if _, err := n.Add(ctx, Values{"address": "192.0.2.1" + string(rune('0'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	if ids, err := n.List(ctx); err != nil || len(ids) != 3 {
		t.Errorf("POST search with rowCount -1: %v %v", ids, err)
	}
	// the same resource as if search were GET-only: the query must arrive
	// as a query, not inside the path
	n.b.api = withSearchMethods(n.b.api, "GET")
	if ids, err := n.List(ctx); err != nil || len(ids) != 3 {
		t.Errorf("GET search: %v %v", ids, err)
	}
}

func withSearchMethods(a *capability.API, methods ...string) *capability.API {
	cp := *a
	cp.Operations = map[string]*capability.Operation{}
	for k, v := range a.Operations {
		op := *v
		cp.Operations[k] = &op
	}
	cp.Operations["search"].Methods = methods
	return &cp
}

func TestListNoticesMissingRows(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	for i := 0; i < 2; i++ {
		_, _ = n.Add(ctx, Values{"address": "192.0.2.2" + string(rune('0'+i))})
	}
	// a search that pages although rowCount -1 was asked for
	f.searchPage = 1
	n.b.api = withSearchMethods(n.b.api, "GET")
	orig := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.RawQuery = ""
		orig.ServeHTTP(w, r)
	})
	if _, err := n.List(ctx); err == nil || !strings.Contains(err.Error(), "of 2 rows") {
		t.Errorf("paged search must be an error: %v", err)
	}
}

func TestToggle(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, _ := n.Add(ctx, Values{"address": "192.0.2.10"})
	if err := n.Toggle(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if f.nbrs[id]["enabled"] != "0" {
		t.Error("not disabled")
	}
	before := len(f.calls)
	if err := n.Toggle(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	for _, call := range f.calls[before:] {
		if strings.Contains(call, "toggle") {
			t.Error("toggling to the current state must not flip it")
		}
	}
	if err := n.Toggle(ctx, "00000000-0000-4000-8000-000000000099", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("toggle of a missing entry: %v", err)
	}
}

func TestInstanceIsACopy(t *testing.T) {
	c := mustConnect(t, newFake(t))
	in := c.Instance()
	in.Plugins["os-evil"] = "1.0"
	in.Resolved.Packages["os-frr"].Fragment = "x"
	in.Warnings = append(in.Warnings, "x")
	again := c.Instance()
	if again.Plugins["os-evil"] != "" || again.Resolved.Packages["os-frr"].Fragment == "x" || len(again.Warnings) != 0 {
		t.Error("Instance() exposes internal state")
	}
}

func TestBrokenDataIsAnErrorNotAPanic(t *testing.T) {
	f := newFake(t)
	broken := &capability.Set{Catalog: data(t).Catalog, Docs: map[string]*capability.Doc{
		capability.CorePackage: data(t).Docs[capability.CorePackage],
		"os-x":                 {Resources: map[string]*capability.Resource{"x/y": nil}},
	}}
	if _, err := connect(t, f, func(c *Config) { c.Capabilities = broken }); err == nil || !strings.Contains(err.Error(), "null resource") {
		t.Errorf("broken data: %v", err)
	}
}

func TestCall(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	var out map[string]any
	if err := c.Call(ctx, http.MethodPost, "/api/quagga/service/reconfigure", nil, &out); err != nil || out["status"] != "ok" {
		t.Errorf("call: %v %v", out, err)
	}
	if err := c.Call(ctx, http.MethodGet, "/api/../../etc", nil, &out); err == nil {
		t.Error("a path with .. must be refused")
	}
	if err := c.Call(ctx, http.MethodDelete, "/api/x/y", nil, &out); err == nil {
		t.Error("only GET and POST")
	}
}

func TestWriteOnlyFieldsAreNotDecoded(t *testing.T) {
	r := &capability.Resource{Kind: "entries", In: []string{"h"}, Fields: map[string][]*capability.Field{
		"password": {{In: capability.In{All: true}, Type: "UpdateOnlyTextField", Base: "UpdateOnlyTextField", WriteOnly: true}},
		"name":     {{In: capability.In{All: true}, Type: "TextField", Base: "TextField"}},
	}}
	b := &bound{id: "x/y#z", frag: "h", res: r}
	v, err := b.decode(map[string]any{"password": "", "name": "n"}, nil)
	if err != nil || v["name"] != "n" {
		t.Fatal(v, err)
	}
	if _, has := v["password"]; has {
		t.Error("a write-only field reads as empty and would look like drift")
	}
}

// IDs that are not UUIDs exist: interface names, alias names, hashes.
func TestNonUUIDIDsAreAccepted(t *testing.T) {
	for _, id := range []string{"wan", "opt1", "bogons", "0add3c58db981d0d24d5d4ab322e3695", "00000000-0000-4000-8000-000000000001", "a.b_c-d"} {
		if err := checkID(id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// A plugin that answers an unknown UUID with a partial blank template
// (os-nginx): get cannot decide, the search does.
func TestBlankTemplateIsNotAnEntry(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	orig := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/quagga/ospfsettings/getNeighbor/") {
			id := strings.TrimPrefix(r.URL.Path, "/api/quagga/ospfsettings/getNeighbor/")
			f.mu.Lock()
			missing := f.nbrs[id] == nil
			f.mu.Unlock()
			if missing {
				w.Write([]byte(`{"neighbor":{"description":""}}`))
				return
			}
		}
		orig.ServeHTTP(w, r)
	})
	ghost := "00000000-0000-4000-8000-000000000099"
	if _, err := n.Get(ctx, ghost); !errors.Is(err, ErrNotFound) {
		t.Errorf("get of a template: %v", err)
	}
	if err := n.Set(ctx, ghost, Values{"address": "192.0.2.1"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("set must not create the entry: %v", err)
	}
	id, err := n.Add(ctx, Values{"address": "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Delete(ctx, id); err != nil {
		t.Errorf("delete confirmed through the search despite the template: %v", err)
	}
}

func TestServerSetFieldsAndOptionLists(t *testing.T) {
	// which fields are server-set comes from the data (server_set); the
	// spec repository derives it from the field types
	r := &capability.Resource{Kind: "entries", In: []string{"h"}, Fields: map[string][]*capability.Field{
		"id":      {{In: capability.In{All: true}, Type: "UniqueIdField", Base: "UniqueIdField", ServerSet: true}},
		"service": {{In: capability.In{All: true}, Type: "ServiceField", Base: "BaseListField", Options: []capability.Option{{Value: "a"}}}},
		"mode":    {{In: capability.In{All: true}, Type: "OptionField", Base: "BaseListField", Options: []capability.Option{{Value: "a"}}}},
	}}
	b := &bound{id: "x/y#z", frag: "h", res: r, c: &Client{}}
	add := &capability.Operation{Path: "/api/x/y/addZ", Forced: map[string]string{"mode": "a"}}
	plain := &capability.Operation{Path: "/api/x/y/setZ"}
	_, _, err := b.encode(Values{"id": "x"}, plain)
	var inv *ErrInvalid
	if !errors.As(err, &inv) || !strings.Contains(inv.Problems["id"], "set by the firewall") {
		t.Errorf("writing a server-set field: %v", err)
	}
	if _, _, err := b.encode(Values{"service": "added-at-run-time"}, plain); err != nil {
		t.Errorf("a subclass may have more options than the data lists: %v", err)
	}
	if _, _, err := b.encode(Values{"mode": "z"}, plain); !errors.As(err, &inv) {
		t.Errorf("an OptionField's list is complete: %v", err)
	}
	// an endpoint that overwrites a field: refused before sending
	if _, _, err := b.encode(Values{"mode": "a"}, add); !errors.As(err, &inv) || !strings.Contains(inv.Problems["mode"], "forced to") {
		t.Errorf("forced field: %v", err)
	}
	computed := &capability.Operation{Path: "/api/x/y/addZ", Computed: []string{"mode"}}
	if _, _, err := b.encode(Values{"mode": "a"}, computed); !errors.As(err, &inv) || !strings.Contains(inv.Problems["mode"], "computed by") {
		t.Errorf("computed field: %v", err)
	}
}

func TestApplyAcceptsResultOK(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.applyAnswer = map[string]any{"result": "ok"}
	c := mustConnect(t, f)
	s, _ := c.Settings("quagga/ospfsettings")
	_ = s.Set(ctx, Values{"enabled": true})
	if err := c.Apply(ctx); err != nil || len(c.Pending()) != 0 {
		t.Errorf("result ok: %v %v", err, c.Pending())
	}
}

// An action that passes on the output of a configd script, as os-bind's and
// os-dnscrypt-proxy's service/dnsbl (an apply_more of the data since
// generator 0.18.0): {"response": "OK\n\n"} is success, any other output
// (configd answers "Execute error" when the script fails) is not.
func TestApplyAcceptsConfigdOK(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		answer string
		ok     bool
	}{{"OK\n\n", true}, {"ok", true}, {"Execute error\n", false}, {"", false}} {
		f := newFake(t)
		f.applyAnswer = map[string]any{"response": tc.answer}
		c := mustConnect(t, f)
		s, _ := c.Settings("quagga/ospfsettings")
		_ = s.Set(ctx, Values{"enabled": true})
		err := c.Apply(ctx)
		if ok := err == nil && len(c.Pending()) == 0; ok != tc.ok {
			t.Errorf("response %q: success %v, want %v (%v)", tc.answer, ok, tc.ok, err)
		}
	}
}

// A delete endpoint that answers nothing (gap result-not-returned): only
// the existence check decides.
func TestSilentDelete(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, _ := n.Add(ctx, Values{"address": "192.0.2.10"})
	f.delSilent = true
	if err := n.Delete(ctx, id); err == nil {
		t.Error("an empty answer without the gap in the data must be an error")
	}
	id2, _ := n.Add(ctx, Values{"address": "192.0.2.11"})
	api := *n.b.api
	api.Operations = map[string]*capability.Operation{}
	for k, v := range n.b.api.Operations {
		op := *v
		api.Operations[k] = &op
	}
	api.Operations["del"].Gaps = []string{"result-not-returned"}
	n.b.api = &api
	if err := n.Delete(ctx, id2); err != nil {
		t.Errorf("silent delete with the gap: %v", err)
	}
	f.delKeeps = true
	id3, _ := n.Add(ctx, Values{"address": "192.0.2.12"})
	if err := n.Delete(ctx, id3); err == nil {
		t.Error("a silent delete that did not delete must be noticed")
	}
}

// A field the endpoint stores in another form (nginx base64-encodes error
// page content) is written, but not compared on read-back.
func TestTransformedFieldIsWrittenNotCompared(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	api := *n.b.api
	api.Operations = map[string]*capability.Operation{}
	for k, v := range n.b.api.Operations {
		op := *v
		api.Operations[k] = &op
	}
	api.Operations["add"].Transformed = []string{"description"}
	n.b.api = &api
	f.encodeSets = map[string]bool{"description": true} // stored base64-encoded, as nginx error pages
	if _, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "x"}); err != nil {
		t.Errorf("transformed field compared on read-back: %v", err)
	}
	api.Operations["add"].Transformed = nil
	var na *ErrNotApplied
	if _, err := n.Add(ctx, Values{"address": "192.0.2.11", "description": "x"}); !errors.As(err, &na) {
		t.Errorf("without the mark the difference must be reported: %v", err)
	}
}

// More rows than the total is not an error: 26.1's firewall/d_nat search
// adds anti-lockout rules it does not count. The real entries can still
// be found, set and deleted.
func TestSearchWithUncountedRows(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.virtualRows = []string{"lockout_0", "lockout_1"}
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, err := n.Add(ctx, Values{"address": "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := n.List(ctx)
	if err != nil || len(ids) != 3 {
		t.Fatalf("list with uncounted rows: %v %v", ids, err)
	}
	if err := n.Set(ctx, id, Values{"description": "x"}); err != nil {
		t.Errorf("set: %v", err)
	}
	if err := n.Delete(ctx, id); err != nil {
		t.Errorf("delete: %v", err)
	}
}

// A write-only field (UpdateOnlyTextField, e.g. a password) is stored but
// always reads back as "". The read-back must skip it, or every write of
// a secret would fail as "not applied"; Get leaves it out.
func TestWriteOnlyFieldIsNotReadBack(t *testing.T) {
	ctx := context.Background()
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	frag := frrFragment(t, s)
	fd := s.Docs["os-frr"].Resources[neighbors].FieldFor("description", frag)
	fd.Type, fd.Base, fd.WriteOnly = "UpdateOnlyTextField", "UpdateOnlyTextField", true
	f := newFake(t)
	f.writeOnly = map[string]bool{"description": true}
	c, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	id, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "secret"})
	if err != nil {
		t.Fatalf("add with a write-only field: %v", err)
	}
	if err := n.Set(ctx, id, Values{"description": "secret2"}); err != nil {
		t.Errorf("set of a write-only field: %v", err)
	}
	got, err := n.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["description"]; ok {
		t.Errorf("get must leave a write-only field out: %v", got)
	}
	if f.nbrs[id]["description"] != "secret2" {
		t.Errorf("the value must still be sent and stored: %q", f.nbrs[id]["description"])
	}
}

// Claim: a change whose answer is lost (connection reset, broken JSON, a
// server error) may have been saved. The error says so (ErrOutcomeUnknown,
// cause kept) and the apply endpoint is pending, so Apply activates it.
func TestLostAnswerMarksPending(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"abort", "garble"} {
		t.Run(mode, func(t *testing.T) {
			f := newFake(t)
			c := mustConnect(t, f)
			n, _ := c.Entries(neighbors)
			id, err := n.Add(ctx, Values{"address": "192.0.2.10"})
			if err != nil {
				t.Fatal(err)
			}
			if err := n.Apply(ctx); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			f.loseAnswer = mode
			f.mu.Unlock()
			err = n.Set(ctx, id, Values{"description": "changed"})
			if !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("Set with a lost answer: %v, want ErrOutcomeUnknown", err)
			}
			if p := c.Pending(); len(p) != 1 {
				t.Errorf("after a lost answer the apply endpoint must be pending: %v", p)
			}
			f.mu.Lock()
			stored := f.nbrs[id]["description"]
			f.mu.Unlock()
			if stored != "changed" {
				t.Fatalf("the fake did not process the change: %q", stored)
			}
			st, _ := c.Settings("quagga/ospfsettings")
			if err := st.Set(ctx, Values{"routerid": "192.0.2.1"}); !errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("Settings.Set with a lost answer: %v, want ErrOutcomeUnknown", err)
			}
			if _, err := n.Add(ctx, Values{"address": "192.0.2.11"}); !errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("Add with a lost answer: %v, want ErrOutcomeUnknown", err)
			}
			if err := n.Toggle(ctx, id, false); !errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("Toggle with a lost answer: %v, want ErrOutcomeUnknown", err)
			}
			if err := n.Delete(ctx, id); !errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("Delete with a lost answer: %v, want ErrOutcomeUnknown", err)
			}
			f.mu.Lock()
			f.loseAnswer = ""
			f.mu.Unlock()
			before := f.applied
			if err := c.Apply(ctx); err != nil || f.applied != before+1 || len(c.Pending()) != 0 {
				t.Errorf("Apply after lost answers: %v, applied %d->%d, pending %v", err, before, f.applied, c.Pending())
			}
		})
	}
	// a request refused before it is sent is not "outcome unknown"
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	f.srv.Close()
	if _, err := n.Add(ctx, Values{"address": "192.0.2.12"}); err == nil || errors.Is(err, ErrOutcomeUnknown) || len(c.Pending()) != 0 {
		t.Errorf("a request that never reached the firewall: %v, pending %v", err, c.Pending())
	}
}

// Claim: with Config.ParallelWrites a long apply does not block other
// changes to the same model, and a caller whose context ends stops
// waiting for a lock (a provider's Ctrl-C or timeout must not hang for
// minutes behind an apply).
func TestLocksRespectTheContext(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.AutoApply = true; cfg.ParallelWrites = true })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	f.applyGate, f.applyStart = make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := n.Add(ctx, Values{"address": "192.0.2.10"}); err != nil {
			t.Errorf("first add: %v", err)
		}
	}()
	<-f.applyStart // the first add's apply is running and holds the apply lock
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	start := time.Now()
	id, err := n.Add(short, Values{"address": "192.0.2.11"})
	if id == "" {
		t.Errorf("the second add was blocked by the first add's apply: %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting for the apply lock must end with the context: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the second add waited %v", d)
	}
	close(f.applyGate)
	wg.Wait()
	f.mu.Lock()
	stored := len(f.nbrs)
	f.mu.Unlock()
	if stored != 2 {
		t.Errorf("entries stored: %d, want 2", stored)
	}
	if p := c.Pending(); len(p) != 1 {
		t.Errorf("the second add's apply did not run, so it must stay pending: %v", p)
	}
}

// Claim (README): a set the firewall rejects is an *ErrValidation naming
// the fields, for entries and settings alike, and marks nothing pending
// (nothing was saved).
func TestSetRejectedByTheFirewall(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	s, _ := c.Settings("quagga/ospfsettings")
	id, err := n.Add(ctx, Values{"address": "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.setAnswer = map[string]any{"result": "failed", "validations": map[string]any{"neighbor.priority": "out of range", "ospf.routerid": "not an id"}}
	f.mu.Unlock()
	var v *ErrValidation
	if err := n.Set(ctx, id, Values{"priority": 7}); !errors.As(err, &v) || v.Fields["priority"] == "" {
		t.Errorf("entries: %v", err)
	}
	if err := s.Set(ctx, Values{"routerid": "192.0.2.1"}); !errors.As(err, &v) || v.Fields["routerid"] == "" {
		t.Errorf("settings: %v", err)
	}
	if p := c.Pending(); len(p) != 0 {
		t.Errorf("a rejected write saved nothing, but pending: %v", p)
	}
}

// Claim (F6): a write whose read-back fails is an error, never a success:
// the write cannot be confirmed (the GUI answering 502 while it restarts).
func TestReadBackFailureIsAnError(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	s, _ := c.Settings("quagga/ospfsettings")
	f.mu.Lock()
	f.getStatus = 502
	f.mu.Unlock()
	if err := s.Set(ctx, Values{"routerid": "192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "reading back") {
		t.Errorf("settings: %v", err)
	}
	// add does not read before it posts: the post succeeds, the read-back
	// fails
	if _, err := n.Add(ctx, Values{"address": "192.0.2.12"}); err == nil || !strings.Contains(err.Error(), "reading back") {
		t.Errorf("entries: %v", err)
	}
}

// Claim (K5): where get answers an unknown ID with a template, the search
// decides, and it matches the ID: another existing entry does not make a
// deleted one exist. Get and Set of the deleted ID are ErrNotFound, and
// Set does not create it again.
func TestTemplateControllerMatchesTheID(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.fullTemplate = true
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	keep, err := n.Add(ctx, Values{"address": "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	gone, err := n.Add(ctx, Values{"address": "192.0.2.11"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	delete(f.nbrs, gone) // deleted elsewhere
	f.mu.Unlock()
	if _, err := n.Get(ctx, gone); !errors.Is(err, ErrNotFound) {
		t.Errorf("get of the deleted entry: %v", err)
	}
	if err := n.Set(ctx, gone, Values{"description": "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("set of the deleted entry: %v", err)
	}
	f.mu.Lock()
	_, recreated := f.nbrs[gone]
	f.mu.Unlock()
	if recreated {
		t.Error("set created the deleted entry again")
	}
	if _, err := n.Get(ctx, keep); err != nil {
		t.Errorf("the other entry: %v", err)
	}
}

// Claim (README, design.md): by default a Client runs one change or apply
// at a time; a change waits for a running apply (and gives up with its
// context), reads do not wait.
func TestWritesAreSerialisedByDefault(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.AutoApply = true })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	s, _ := c.Settings("quagga/ospfsettings")
	f.applyGate, f.applyStart = make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := n.Add(ctx, Values{"address": "192.0.2.10"}); err != nil {
			t.Errorf("first add: %v", err)
		}
	}()
	<-f.applyStart // the first add's apply is running
	if _, err := s.Get(ctx); err != nil {
		t.Errorf("a read must not wait for the apply: %v", err)
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := s.Set(short, Values{"routerid": "192.0.2.1"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a change to another model must wait for the apply: %v", err)
	}
	f.mu.Lock()
	routerid := f.ospf["routerid"]
	f.mu.Unlock()
	if routerid != "" {
		t.Error("the waiting change was sent")
	}
	close(f.applyGate)
	wg.Wait()
	f.applyGate = nil
	if err := s.Set(ctx, Values{"routerid": "192.0.2.1"}); err != nil {
		t.Errorf("after the apply: %v", err)
	}
}

// Claim (README, DEV-5): on a list whose get answers unknown IDs with a
// template, reading N entries costs one search, not N; a change through
// the Client and every write check search afresh, so a write never trusts
// a remembered list.
func TestExistenceSearchIsReusedByGet(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.fullTemplate = true
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	var ids []string
	for _, a := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		id, err := n.Add(ctx, Values{"address": a})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	searches := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		k := 0
		for _, call := range f.calls {
			if strings.HasSuffix(call, "/searchNeighbor") {
				k++
			}
		}
		return k
	}
	before := searches()
	for _, id := range ids {
		if _, err := n.Get(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if d := searches() - before; d != 1 {
		t.Errorf("reading %d entries made %d searches, want 1", len(ids), d)
	}
	// deleted elsewhere: a write searches afresh and refuses
	f.mu.Lock()
	delete(f.nbrs, ids[0])
	f.mu.Unlock()
	if err := n.Set(ctx, ids[0], Values{"description": "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("set of an entry deleted elsewhere: %v", err)
	}
	// a delete through the client of an entry already deleted elsewhere
	// (answered "not found"): the remembered list is dropped
	if _, err := n.Get(ctx, ids[1]); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	delete(f.nbrs, ids[1])
	f.mu.Unlock()
	if err := n.Delete(ctx, ids[1]); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete of an entry deleted elsewhere: %v", err)
	}
	if _, err := n.Get(ctx, ids[1]); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
	// turned off: every get searches
	off, err := connect(t, f, func(cfg *Config) { cfg.ExistsCacheTTL = -1 })
	if err != nil {
		t.Fatal(err)
	}
	on, _ := off.Entries(neighbors)
	before = searches()
	for i := 0; i < 2; i++ {
		if _, err := on.Get(ctx, ids[2]); err != nil {
			t.Fatal(err)
		}
	}
	if d := searches() - before; d != 2 {
		t.Errorf("without the cache: %d searches for 2 gets", d)
	}
}

// Claim (README, CON-3): nil clears a field: it is sent as the empty
// value, and the read-back compares with that.
func TestNilClearsAField(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	s, _ := c.Settings("quagga/ospfsettings")
	id, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "x", "priority": 5})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Set(ctx, id, Values{"description": nil, "priority": nil}); err != nil {
		t.Fatal(err)
	}
	got, err := n.Get(ctx, id)
	if err != nil || got["description"] != "" || got["priority"] != nil {
		t.Errorf("after clearing: %#v %v", got, err)
	}
	if err := s.Set(ctx, Values{"costreference": 100}); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, Values{"costreference": nil}); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get(ctx); v["costreference"] != nil {
		t.Errorf("settings after clearing: %#v", v["costreference"])
	}
}
