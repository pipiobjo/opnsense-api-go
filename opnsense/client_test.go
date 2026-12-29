// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

const neighbors = "quagga/ospfsettings#neighbors.neighbor"

var realData *capability.Set

func data(t *testing.T) *capability.Set {
	t.Helper()
	if realData == nil {
		s, err := capability.Load(os.DirFS("capability/testdata/catalog"))
		if err != nil {
			t.Fatal(err)
		}
		realData = s
	}
	return realData
}

// frrFragment: the fragment the data selects for the fake firewall's
// os-frr 2.1 on 26.7.9_3, read from the raw data; tests never name hashes,
// so a refreshed test data set (tools/testdata.sh) needs no test change.
func frrFragment(t *testing.T, s *capability.Set) string {
	t.Helper()
	h := s.Docs["os-frr"].Select[s.Catalog.Cores["26.7.9_3"].Framework]["2.1"]
	if h == "" {
		t.Fatal("os-frr 2.1 on 26.7.9_3 is not in the test data")
	}
	return h
}

// newestCore26_7: the newest 26.7 core of the test data.
func newestCore26_7(s *capability.Set) string {
	newest := ""
	for v, c := range s.Catalog.Cores {
		if c.Series == "26.7" && (newest == "" || capability.CompareVersions(v, newest) > 0) {
			newest = v
		}
	}
	return newest
}

func connect(t *testing.T, f *fakeFirewall, mod ...func(*Config)) (*Client, error) {
	t.Helper()
	cfg := Config{URL: f.srv.URL, Key: "key", Secret: "secret", TLS: TLS{PinSHA256: f.pin()}, Capabilities: data(t)}
	for _, m := range mod {
		m(&cfg)
	}
	return New(context.Background(), cfg)
}

func mustConnect(t *testing.T, f *fakeFirewall) *Client {
	t.Helper()
	c, err := connect(t, f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDetectExact(t *testing.T) {
	f := newFake(t)
	c := mustConnect(t, f)
	inst := c.Instance()
	if inst.Core != "26.7.9_3" || inst.Plugins["os-frr"] != "2.1" || len(inst.Plugins) != 1 {
		t.Errorf("instance: %+v", inst)
	}
	if len(inst.Warnings) != 0 {
		t.Errorf("warnings for an exact match: %v", inst.Warnings)
	}
	if r := inst.Resolved.Packages["os-frr"]; r.Match != capability.MatchExact || r.Fragment != frrFragment(t, data(t)) {
		t.Errorf("os-frr: %+v", r)
	}
}

// The data state in use is reported, so a bug report names it.
func TestInstanceReportsDataID(t *testing.T) {
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	s.Catalog.DataID = "0123456789abcdef"
	c, err := connect(t, newFake(t), func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Instance().DataID; got != "0123456789abcdef" {
		t.Errorf("Instance().DataID = %q", got)
	}
}

func TestDetectHotfixIsANote(t *testing.T) {
	f := newFake(t)
	f.core = "26.7.9"
	in := mustConnect(t, f).Instance()
	if len(in.Warnings) != 0 || !strings.Contains(strings.Join(in.Notes, "|"), "other hotfix revision") {
		t.Errorf("another hotfix revision must be a note, not a warning: notes %q, warnings %q", in.Notes, in.Warnings)
	}
}

func TestDetectAssumedAndRefused(t *testing.T) {
	f := newFake(t)
	f.core = "26.7.99"
	c := mustConnect(t, f)
	if w := strings.Join(c.Instance().Warnings, "|"); !strings.Contains(w, "assuming "+newestCore26_7(data(t))) {
		t.Errorf("want a warning about the assumed core, got %q", w)
	}
	if _, err := connect(t, f, func(c *Config) { c.UnknownVersion = Refuse }); err == nil {
		t.Error("Refuse must fail for an unknown core")
	}
}

func TestTLSPinAndAuth(t *testing.T) {
	f := newFake(t)
	_, err := connect(t, f, func(c *Config) { c.TLS.PinSHA256 = strings.Repeat("ab", 32) })
	if err == nil || !strings.Contains(err.Error(), "does not match the pin") {
		t.Errorf("wrong pin: %v", err)
	}
	_, err = connect(t, f, func(c *Config) { c.TLS = TLS{} })
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("self-signed without pin or CA must fail: %v", err)
	}
	c, err := connect(t, f, func(c *Config) { c.TLS = TLS{InsecureSkipVerify: true} })
	if err != nil || c.Instance().Warnings[0] != InsecureWarning {
		t.Errorf("InsecureSkipVerify must connect and warn: %v", err)
	}
	if _, err := connect(t, f, func(c *Config) { c.TLS.InsecureSkipVerify = true }); err == nil {
		t.Error("InsecureSkipVerify together with a pin must be refused")
	}
	_, err = connect(t, f, func(c *Config) { c.Secret = "wrong" })
	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("wrong secret: %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Error("the secret must not appear in the error")
	}
	_, err = connect(t, f, func(c *Config) { c.URL = strings.Replace(f.srv.URL, "https", "http", 1) })
	if err == nil {
		t.Error("http:// must be refused")
	}
}

func TestEntriesCycle(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, err := c.Entries(neighbors)
	if err != nil {
		t.Fatal(err)
	}
	id, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "lab", "priority": int64(5)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := n.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want := Values{"address": "192.0.2.10", "description": "lab", "priority": int64(5), "enabled": true, "pollinterval": nil}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("get:\n got %#v\nwant %#v", got, want)
	}
	if err := n.Set(ctx, id, Values{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	if got, _ := n.Get(ctx, id); got["enabled"] != false || got["description"] != "lab" {
		t.Errorf("partial set changed other fields or did not apply: %#v", got)
	}
	ids, err := n.List(ctx)
	if err != nil || len(ids) != 1 || ids[0] != id {
		t.Errorf("list: %v %v", ids, err)
	}
	if p := c.Pending(); len(p) != 1 || p[0] != "/api/quagga/service/reconfigure" {
		t.Errorf("pending: %v", p)
	}
	if err := c.Apply(ctx); err != nil || f.applied != 1 || len(c.Pending()) != 0 {
		t.Errorf("apply: %v, applied %d, pending %v", err, f.applied, c.Pending())
	}
	if err := n.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
	if err := n.Delete(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	// OPNsense would create the entry again under this UUID
	if err := n.Set(ctx, id, Values{"address": "192.0.2.11"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("set of a deleted entry must fail, not recreate it: %v", err)
	}
	if len(f.nbrs) != 0 {
		t.Errorf("the deleted entry was recreated: %v", f.nbrs)
	}
}

func TestNothingIsSentThatTheVersionDoesNotHave(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	before := len(f.calls)
	_, err := n.Add(ctx, Values{"address": "192.0.2.10", "bogus": "x"})
	var na *ErrFieldNotAvailable
	if !errors.As(err, &na) || na.Field != "bogus" {
		t.Errorf("unknown field: %v", err)
	}
	_, err = n.Add(ctx, Values{"address": "192.0.2.10", "priority": "high", "enabled": "yes"})
	var inv *ErrInvalid
	if !errors.As(err, &inv) || inv.Problems["enabled"] == "" {
		t.Errorf("invalid values: %v", err)
	}
	if len(f.calls) != before {
		t.Errorf("requests were sent despite local errors: %v", f.calls[before:])
	}
	// required values are left to the firewall (the model's "required" is
	// not reliable for add)
	_, err = n.Add(ctx, Values{"description": "no address"})
	var val *ErrValidation
	if !errors.As(err, &val) || val.Fields["address"] == "" {
		t.Errorf("missing required field: %v", err)
	}
}

// A field that exists in other versions of the package only: the resource
// is there, but sending the field would be ignored by OPNsense, so it is
// refused, naming the versions that have it, and nothing is sent. The data
// is changed so that carp_demote of quagga/ospfsettings exists in every
// fragment except the one of os-frr 2.1 (the real data has no such field
// for the versions the fake runs, so the test would otherwise prove
// nothing).
func TestFieldOfAnotherVersion(t *testing.T) {
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	frag := frrFragment(t, s)
	r := s.Docs["os-frr"].Resources["quagga/ospfsettings"]
	v := r.FieldFor("carp_demote", frag)
	if v == nil {
		t.Fatal("test data: carp_demote missing in os-frr 2.1")
	}
	var others []string
	for _, h := range r.In {
		if h != frag {
			others = append(others, h)
		}
	}
	other := *v
	other.In = capability.In{Hashes: others}
	r.Fields["carp_demote"] = []*capability.Field{&other}

	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Settings("quagga/ospfsettings")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Info().Fields["carp_demote"]; ok {
		t.Fatal("carp_demote must not be a field of this version")
	}
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	err = st.Set(context.Background(), Values{"carp_demote": true})
	var na *ErrFieldNotAvailable
	if !errors.As(err, &na) || na.Field != "carp_demote" || na.Have != "2.1" || len(na.AvailableIn) == 0 {
		t.Fatalf("field of another version: %v", err)
	}
	if err := st.Check(Values{"carp_demote": true}); !errors.As(err, &na) {
		t.Errorf("Check: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 0 {
		t.Errorf("requests were sent: %v", f.calls)
	}
}

func TestResourceNotAvailable(t *testing.T) {
	f := newFake(t)
	delete(f.plugins, "os-frr")
	c := mustConnect(t, f)
	_, err := c.Entries(neighbors)
	var na *ErrNotAvailable
	if !errors.As(err, &na) || na.Package != "os-frr" || na.Have != "" {
		t.Errorf("not installed: %v", err)
	}
	if _, err := c.Entries("nothing/here#x"); !errors.As(err, &na) || na.Package != "" {
		t.Errorf("unknown resource: %v", err)
	}
	f2 := newFake(t)
	if _, err := mustConnect(t, f2).Settings(neighbors); err == nil {
		t.Error("an entry list is not a settings resource")
	}
}

func TestReadBackCatchesWhatTheServerIgnored(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.dropSets["description"] = true // the server says "saved" but keeps the old value
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	id, err := n.Add(ctx, Values{"address": "192.0.2.10", "description": "lost"})
	var na *ErrNotApplied
	if !errors.As(err, &na) || id == "" || len(na.Diffs) != 1 || na.Diffs[0].Field != "description" || na.Diffs[0].Sent != "lost" {
		t.Errorf("read-back: id %q, %v", id, err)
	}
}

// A read-back difference is always an error; the capability data only
// explains it: Cause and Hint name custom-write (the field's type converts
// values) or custom-save (the resource is stored through own code), and say
// nothing when the data knows no reason. Info.CustomSave says the same
// before any write, from the resource or its write operation.
func TestReadBackCause(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name      string
		mark      func(r *capability.Resource, frag string)
		cause     string
		hintParts []string
	}{
		{"unexplained", func(*capability.Resource, string) {}, "", nil},
		{"field converts", func(r *capability.Resource, frag string) {
			r.FieldFor("description", frag).Gaps = []string{"custom-write"}
		}, CauseCustomWrite, []string{"description: its field type converts values", "custom-write"}},
		{"resource stored by own code", func(r *capability.Resource, frag string) {
			r.APIFor(frag).Gaps = []string{"custom-save"}
		}, CauseCustomSave, []string{"through its own code", "custom-save"}},
		{"write operation stored by own code", func(r *capability.Resource, frag string) {
			r.APIFor(frag).Operations["add"].Gaps = []string{"custom-save"}
		}, CauseCustomSave, []string{"through its own code", "custom-save"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // a private copy: marks stay in this test
			if err != nil {
				t.Fatal(err)
			}
			frag := frrFragment(t, s)
			c.mark(s.Docs["os-frr"].Resources[neighbors], frag)
			f := newFake(t)
			f.dropSets["description"] = true
			cl, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s })
			if err != nil {
				t.Fatal(err)
			}
			n, _ := cl.Entries(neighbors)
			if got := n.Info().CustomSave; got != (c.cause == CauseCustomSave) {
				t.Errorf("Info.CustomSave %v", got)
			}
			_, err = n.Add(ctx, Values{"address": "192.0.2.10", "description": "lost"})
			var na *ErrNotApplied
			if !errors.As(err, &na) || len(na.Diffs) != 1 {
				t.Fatalf("a difference must stay an error whatever the data says: %v", err)
			}
			if na.Diffs[0].Cause != c.cause {
				t.Errorf("cause %q, want %q", na.Diffs[0].Cause, c.cause)
			}
			for _, h := range c.hintParts {
				if !strings.Contains(na.Hint, h) {
					t.Errorf("hint %q lacks %q", na.Hint, h)
				}
			}
			if c.cause == "" && na.Hint != "" {
				t.Errorf("no hint without a known cause: %q", na.Hint)
			}
		})
	}
}

func TestValidationFromTheFirewall(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	// a value the client's own checks pass, refused by the firewall
	f.addAnswer = map[string]any{"result": "failed", "validations": map[string]any{"neighbor.address": "Entry \"192.0.2.14\" is not a valid network segment or IP address."}}
	_, err := n.Add(ctx, Values{"address": "192.0.2.14"})
	var v *ErrValidation
	if !errors.As(err, &v) || !strings.Contains(v.Fields["address"], "valid network") {
		t.Errorf("validation: %v", err)
	}
}

func TestSettings(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	c := mustConnect(t, f)
	s, err := c.Settings("quagga/ospfsettings")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, Values{"enabled": true, "routerid": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got["enabled"] != true || got["routerid"] != "192.0.2.1" || got["costreference"] != nil {
		t.Errorf("settings: %#v", got)
	}
	if _, ok := got["neighbors.neighbor"]; ok {
		t.Error("entry lists inside the model are not settings fields")
	}
	if f.ospf["logadjacencychanges"] != "0" {
		t.Error("a partial set must not touch other fields")
	}
}

func TestAutoApply(t *testing.T) {
	f := newFake(t)
	c, err := connect(t, f, func(c *Config) { c.AutoApply = true })
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.Settings("quagga/ospfsettings")
	if err := s.Set(context.Background(), Values{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if f.applied != 1 || len(c.Pending()) != 0 {
		t.Errorf("auto apply: applied %d, pending %v", f.applied, c.Pending())
	}
}

// The fake speaks HTTP/2, as the firewall does (the transport prefers it,
// because OPNsense cuts large HTTP/1.1 answers).
func TestFakeSpeaksHTTP2(t *testing.T) {
	f := newFake(t)
	resp, err := f.srv.Client().Get(f.srv.URL + "/api/core/firmware/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("fake answers %s, want HTTP/2", resp.Proto)
	}
}
