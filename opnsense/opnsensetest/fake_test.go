// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsensetest_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
	"github.com/pipiobjo/opnsense-api-go/opnsense/opnsensetest"
)

const (
	settingsID = "quagga/ospfsettings"
	neighbors  = "quagga/ospfsettings#neighbors.neighbor"
	networks   = "quagga/ospfsettings#networks.network"
)

func setup(t *testing.T, cfg opnsensetest.Config) (*opnsensetest.Firewall, *opnsense.Client) {
	t.Helper()
	if cfg.Data == nil {
		data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Data = data
	}
	data := cfg.Data
	if cfg.Core == "" {
		cfg.Core = "26.7.9_3"
	}
	if cfg.Plugins == nil && !cfg.AllPlugins {
		cfg.Plugins = map[string]string{"os-frr": "2.1"}
	}
	fw := opnsensetest.New(t, cfg)
	c, err := opnsense.New(context.Background(), opnsense.Config{
		URL: fw.URL(), Key: opnsensetest.Key, Secret: opnsensetest.Secret,
		TLS: opnsense.TLS{PinSHA256: fw.Pin()}, Capabilities: data, AutoApply: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fw, c
}

// TestFakeDetected: the client detects the configured versions.
func TestFakeDetected(t *testing.T) {
	_, c := setup(t, opnsensetest.Config{})
	in := c.Instance()
	if in.Core != "26.7.9_3" || in.Plugins["os-frr"] != "2.1" {
		t.Errorf("detected %s %v", in.Core, in.Plugins)
	}
	if _, err := c.Entries(neighbors); err != nil {
		t.Errorf("plugin resource not available: %v", err)
	}
}

// TestFakeSettings: get, set of one field, other fields unchanged, apply.
func TestFakeSettings(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{})
	s, err := c.Settings(settingsID)
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(context.Background(), opnsense.Values{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	after, err := s.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if after["enabled"] != true {
		t.Errorf("enabled = %v", after["enabled"])
	}
	for k, v := range before {
		if k != "enabled" && after[k] != v && !(v == nil && after[k] == nil) {
			if _, isList := v.([]string); !isList {
				t.Errorf("%s changed: %v -> %v", k, v, after[k])
			}
		}
	}
	if n := countApplies(fw); n == 0 {
		t.Error("no apply after a change")
	}
}

func countApplies(fw *opnsensetest.Firewall) int {
	n := 0
	for _, c := range fw.Calls() {
		if strings.HasSuffix(c, "/reconfigure") {
			n++
		}
	}
	return n
}

// TestFakeEntriesLifecycle: add, get, find, set, delete, not found.
func TestFakeEntriesLifecycle(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{})
	e, err := c.Entries(neighbors)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1", "description": "n1"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Get(ctx, id)
	if err != nil || v["address"] != "192.0.2.1" {
		t.Fatalf("get: %v %v", v, err)
	}
	rows, err := e.Find(ctx, opnsense.Values{"description": "n1"})
	if err != nil || len(rows) != 1 || rows[0].ID != id {
		t.Fatalf("find: %v %v", rows, err)
	}
	if err := e.Set(ctx, id, opnsense.Values{"description": "n2"}); err != nil {
		t.Fatal(err)
	}
	if got := fw.Entries(neighbors)[id]["description"]; got != "n2" {
		t.Errorf("stored description %q", got)
	}
	if err := e.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get(ctx, id); !errors.Is(err, opnsense.ErrNotFound) {
		t.Errorf("deleted entry: %v", err)
	}
}

// TestFakeChangedElsewhere: a value changed outside the client reads back.
func TestFakeChangedElsewhere(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{})
	e, _ := c.Entries(neighbors)
	id, err := e.Add(context.Background(), opnsense.Values{"address": "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	fw.Change(neighbors, id, "description", "elsewhere")
	v, _ := e.Get(context.Background(), id)
	if v["description"] != "elsewhere" {
		t.Errorf("description %v", v["description"])
	}
	fw.Remove(neighbors, id)
	if _, err := e.Get(context.Background(), id); !errors.Is(err, opnsense.ErrNotFound) {
		t.Errorf("removed entry: %v", err)
	}
}

// TestFakeValidation: a bad boolean is refused by the firewall (the
// client's own check is bypassed with a raw call); like OPNsense, only the
// fields a write changes are checked, so a stored value that is no longer
// valid does not block a write of another field.
func TestFakeValidation(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{})
	set := func(v map[string]any) map[string]any {
		var resp map[string]any
		if err := c.Call(context.Background(), "POST", "/api/quagga/ospfsettings/set", map[string]any{"ospf": v}, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := set(map[string]any{"enabled": "2"}); resp["result"] != "failed" {
		t.Errorf("bad boolean accepted: %v", resp)
	}
	fw.Change("quagga/ospfsettings", "", "carp_demote", "2")
	if resp := set(map[string]any{"enabled": "1"}); resp["result"] != "saved" {
		t.Errorf("a write of another field refused because of a stored invalid value: %v", resp)
	}
	if resp := set(map[string]any{"carp_demote": "3"}); resp["result"] != "failed" {
		t.Errorf("a changed invalid value accepted: %v", resp)
	}
}

// TestFakeNormalizeAndDrop: the hooks make the client's read-back see a
// converted value and a value that was not kept.
func TestFakeNormalizeAndDrop(t *testing.T) {
	_, c := setup(t, opnsensetest.Config{
		Normalize: func(_, field, s string) string {
			if field == "description" {
				return strings.ToUpper(s)
			}
			return s
		},
		Drop: func(_, field string) bool { return field == "pollinterval" },
	})
	e, _ := c.Entries(neighbors)
	_, err := e.Add(context.Background(), opnsense.Values{"address": "192.0.2.1", "description": "abc", "pollinterval": int64(30)})
	var na *opnsense.ErrNotApplied
	if !errors.As(err, &na) || len(na.Diffs) != 2 {
		t.Fatalf("want two read-back differences, got %v", err)
	}
}

// TestFakeStoresAsTheData: the fake stores a value converted as the data
// says (limits.write, limits.case), as the firewall does, and the client
// does not count that as a difference; anything else still is one.
func TestFakeStoresAsTheData(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range data.Docs["os-frr"].Resources[neighbors].Fields["description"] {
		v.Limits = &capability.Limits{Write: capability.WriteTrim}
	}
	_, c := setup(t, opnsensetest.Config{Data: data, Normalize: func(_, field, s string) string {
		if field == "address" {
			return s + "0"
		}
		return s
	}})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1", "description": " abc "})
	var na *opnsense.ErrNotApplied
	if !errors.As(err, &na) || len(na.Diffs) != 1 || na.Diffs[0].Field != "address" {
		t.Fatalf("want only the undescribed change of address, got %v", err)
	}
	got, err := e.Get(ctx, id)
	if err != nil || got["description"] != "abc" {
		t.Errorf("description stored as %q (%v), want trimmed", got["description"], err)
	}
}

// TestFakeFailApply: the hook makes an activation fail; the change is
// saved, and the client reports ErrApply.
func TestFakeFailApply(t *testing.T) {
	fail := true
	fw, c := setup(t, opnsensetest.Config{FailApply: func(string) bool { return fail }})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1"})
	var ea *opnsense.ErrApply
	if !errors.As(err, &ea) || id == "" || len(fw.Entries(neighbors)) != 1 {
		t.Fatalf("failed activation: %v, id %q", err, id)
	}
	fail = false
	if err := e.Apply(ctx); err != nil || fw.Applied(ea.Endpoint) != 1 {
		t.Errorf("later activation: %v, applied %d", err, fw.Applied(ea.Endpoint))
	}
}

// TestFakeFail: the hook fails a request without doing anything; a later
// one succeeds.
func TestFakeFail(t *testing.T) {
	fail := ""
	fw, c := setup(t, opnsensetest.Config{Fail: func(method, path string) bool {
		return method == "POST" && fail != "" && strings.HasSuffix(path, "/"+fail)
	}})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	fail = id
	if err := e.Delete(ctx, id); err == nil || len(fw.Entries(neighbors)) != 1 {
		t.Fatalf("failed delete: %v, %d entries", err, len(fw.Entries(neighbors)))
	}
	fail = ""
	if err := e.Delete(ctx, id); err != nil || len(fw.Entries(neighbors)) != 0 {
		t.Errorf("later delete: %v, %d entries", err, len(fw.Entries(neighbors)))
	}
}

// TestFakeLose: the hook does the request and loses its answer: the
// client reports ErrOutcomeUnknown, and the entry exists.
func TestFakeLose(t *testing.T) {
	lose := true
	fw, c := setup(t, opnsensetest.Config{Lose: func(method, path string) bool {
		return lose && method == "POST" && strings.HasSuffix(path, "/addNeighbor")
	}})
	e, _ := c.Entries(neighbors)
	_, err := e.Add(context.Background(), opnsense.Values{"address": "192.0.2.1"})
	if !errors.Is(err, opnsense.ErrOutcomeUnknown) || len(fw.Entries(neighbors)) != 1 {
		t.Errorf("lost answer: %v, %d entries", err, len(fw.Entries(neighbors)))
	}
}

// TestFakeRefuse: the hook refuses a write without doing anything: the
// client reports a failed write, and nothing changed.
func TestFakeRefuse(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{Refuse: func(method, path string) bool {
		return method == "POST" && strings.HasSuffix(path, "/addNeighbor")
	}})
	e, _ := c.Entries(neighbors)
	_, err := e.Add(context.Background(), opnsense.Values{"address": "192.0.2.1"})
	if err == nil || errors.Is(err, opnsense.ErrOutcomeUnknown) || len(fw.Entries(neighbors)) != 0 {
		t.Errorf("refused write: %v, %d entries", err, len(fw.Entries(neighbors)))
	}
}

// TestAddWithoutID: an add that answers without the uuid (the data's gap
// id-not-returned; the fake answers so too) returns the new entry's id,
// found by the search before and after; the entry is read back.
func TestAddWithoutID(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range data.Docs["os-frr"].Resources[neighbors].API {
		a.Operations["add"].Gaps = append(a.Operations["add"].Gaps, capability.GapIDNotReturned)
	}
	fw, c := setup(t, opnsensetest.Config{Data: data})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	if _, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if got := fw.Entries(neighbors)[id]; got["address"] != "192.0.2.2" {
		t.Errorf("id %s is not the new entry: %v", id, fw.Entries(neighbors))
	}
}

// TestFakeComputed: a field a write endpoint fills itself (the data's
// computed, as a timestamp) gets another value on each write.
func TestFakeComputed(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range data.Docs["os-frr"].Resources[neighbors].API {
		for _, op := range []string{"add", "set"} {
			a.Operations[op].Computed = []string{"pollinterval"}
		}
	}
	_, c := setup(t, opnsensetest.Config{Data: data})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	id, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := e.Get(ctx, id)
	if err := e.Set(ctx, id, opnsense.Values{"address": "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	second, _ := e.Get(ctx, id)
	if first["pollinterval"] == nil || first["pollinterval"] == second["pollinterval"] {
		t.Errorf("computed field after add %v, after set %v", first["pollinterval"], second["pollinterval"])
	}
}

// TestApplyMore: a resource with further apply actions (the data's
// apply_more, Unbound's blocklists: dnsbl) is activated by its apply
// endpoint and then by them, in order; a failing further action is the
// activation error, naming its endpoint; Info shows them.
func TestApplyMore(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	const more = "/api/quagga/service/diag"
	for _, a := range data.Docs["os-frr"].Resources[neighbors].API {
		a.ApplyMore = []string{more}
	}
	failMore := false
	fw, c := setup(t, opnsensetest.Config{Data: data, FailApply: func(p string) bool { return failMore && p == more }})
	e, _ := c.Entries(neighbors)
	if in := e.Info(); !slices.Equal(in.ApplyMore, []string{more}) {
		t.Fatalf("Info.ApplyMore %v", in.ApplyMore)
	}
	ctx := context.Background()
	if _, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	apply := e.Info().Apply
	if fw.Applied(apply) != 1 || fw.Applied(more) != 1 {
		t.Errorf("applied: %s %d, %s %d", apply, fw.Applied(apply), more, fw.Applied(more))
	}
	calls := fw.Calls()
	if i, j := slices.Index(calls, "POST "+apply), slices.Index(calls, "POST "+more); i < 0 || j < i {
		t.Errorf("order of the activation: %v", calls)
	}
	failMore = true
	_, err = e.Add(ctx, opnsense.Values{"address": "192.0.2.2"})
	var ea *opnsense.ErrApply
	if !errors.As(err, &ea) || ea.Endpoint != more {
		t.Errorf("a failing further action: %v", err)
	}
}

// TestFakeDynamicOptions: an option outside the static list is refused
// only when the data says the list is complete; otherwise the firewall
// decides at run time, and the fake accepts it.
func TestFakeDynamicOptions(t *testing.T) {
	areas := "quagga/ospfsettings#areas.area"
	for _, dynamic := range []bool{false, true} {
		data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
		if err != nil {
			t.Fatal(err)
		}
		if dynamic {
			for _, v := range data.Docs["os-frr"].Resources[areas].Fields["type"] {
				v.Gaps = append(v.Gaps, capability.GapOptionsDynamic)
			}
		}
		_, c := setup(t, opnsensetest.Config{Data: data})
		var resp map[string]any
		if err := c.Call(context.Background(), "POST", "/api/quagga/ospfsettings/addArea", map[string]any{"area": map[string]any{"id": "192.0.2.1", "type": "not-an-option"}}, &resp); err != nil {
			t.Fatal(err)
		}
		if refused := resp["result"] == "failed"; refused == dynamic {
			t.Errorf("options-dynamic %v: answer %v", dynamic, resp)
		}
	}
}

// TestFakeOffersSampled: a field whose values only the firewall decides
// (a certificate, a configd action) offers the values of the contract
// test's samples, which a real firewall offered and accepted.
func TestFakeOffersSampled(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	areas := "quagga/ospfsettings#areas.area"
	for _, v := range data.Docs["os-frr"].Resources[areas].Fields["type"] {
		v.Gaps = append(v.Gaps, capability.GapOptionsDynamic)
		v.Limits = &capability.Limits{Offered: true}
	}
	// the contract test's sample names the value (not every run's does)
	for _, v := range data.Docs["os-frr"].Resources[areas].Verified {
		if v.Sample == nil {
			v.Sample = map[string]any{}
		}
		v.Sample["type"] = "stub"
	}
	_, c := setup(t, opnsensetest.Config{Data: data})
	e, _ := c.Entries(areas)
	ctx := context.Background()
	opts, err := e.OfferedOptions(ctx, "type")
	if err != nil || len(opts) != 1 || opts[0].Value != "stub" {
		t.Fatalf("offered %v (%v), want the sample's stub", opts, err)
	}
	if _, err := e.Add(ctx, opnsense.Values{"id": "192.0.2.1", "type": "stub"}); err != nil {
		t.Errorf("an offered value is refused: %v", err)
	}
	if _, err := e.Add(ctx, opnsense.Values{"id": "192.0.2.2", "type": "nssa"}); err == nil {
		t.Error("a value not offered is taken")
	}
}

// TestInfoOverwritten: a field a write endpoint sets itself is marked
// (Check refuses a value for it), one no endpoint sets is not.
func TestInfoOverwritten(t *testing.T) {
	for _, ops := range [][]string{{"add", "set"}, {"add"}, {}} {
		data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range data.Docs["os-frr"].Resources[neighbors].API {
			for _, op := range ops {
				a.Operations[op].Computed = append(a.Operations[op].Computed, "description")
			}
		}
		_, c := setup(t, opnsensetest.Config{Data: data})
		e, _ := c.Entries(neighbors)
		if got, want := e.Info().Fields["description"].Overwritten, len(ops) > 0; got != want {
			t.Errorf("computed by %v: Overwritten %v", ops, got)
		}
	}
}

// TestFakeFamilies: families of one entry list (as bind's primary and
// secondary domains) share the entries; a family's add sets its own
// values and its search lists only the entries that have them.
func TestFakeFamilies(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	doc := data.Docs["os-frr"]
	base := doc.Resources[neighbors]
	fam := *base
	fam.Family = "x"
	fam.API = nil
	for _, a := range base.API {
		c := *a
		c.Operations = map[string]*capability.Operation{}
		for name, op := range a.Operations {
			o := *op
			switch name {
			case "add":
				o.Path, o.Forced = o.Path+"X", map[string]string{"description": "x"}
			case "search":
				o.Path += "X"
			}
			c.Operations[name] = &o
		}
		fam.API = append(fam.API, &c)
	}
	doc.Resources[neighbors+"@x"] = &fam
	_, c := setup(t, opnsensetest.Config{Data: data})
	ctx := context.Background()
	plain, _ := c.Entries(neighbors)
	x, err := c.Entries(neighbors + "@x")
	if err != nil {
		t.Fatal(err)
	}
	idX, err := x.Add(ctx, opnsense.Values{"address": "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Add(ctx, opnsense.Values{"address": "192.0.2.2", "description": "y"}); err != nil {
		t.Fatal(err)
	}
	got, err := plain.Get(ctx, idX) // the shared get finds the family's entry
	if err != nil || got["description"] != "x" {
		t.Errorf("family entry through the shared get: %v %v", got, err)
	}
	rows, err := x.Rows(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != idX {
		t.Errorf("the family's search lists %v (%v), want only %s", rows, err, idX)
	}
}

// TestFakeAllPlugins: every plugin of the release's composition is
// installed, at the version the data was built from.
func TestFakeAllPlugins(t *testing.T) {
	_, c := setup(t, opnsensetest.Config{AllPlugins: true})
	if v := c.Instance().Plugins["os-frr"]; v == "" {
		t.Fatalf("os-frr not installed: %v", c.Instance().Plugins)
	}
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	if rp := opnsensetest.ReleasePlugins(data, c.Instance().Core); !reflect.DeepEqual(rp, c.Instance().Plugins) {
		t.Errorf("ReleasePlugins %v, installed %v", rp, c.Instance().Plugins)
	}
	if _, err := c.Entries(neighbors); err != nil {
		t.Errorf("a plugin resource is not available: %v", err)
	}
}

// TestInfoSample: the write test's sample reaches a consumer typed as Get
// returns values, empty ones left out, and it is accepted on write. The
// prefix list's sample has a number (seqnumber), so the typing is exercised;
// the expected values come from Get, not from a copy of the data.
func TestInfoSample(t *testing.T) {
	_, c := setup(t, opnsensetest.Config{})
	e, err := c.Entries("quagga/ospfsettings#prefixlists.prefixlist")
	if err != nil {
		t.Fatal(err)
	}
	in := e.Info()
	if in.Verified == nil || len(in.Verified.Sample) == 0 {
		t.Fatal("no verification or no sample")
	}
	typed := 0
	for name, v := range in.Verified.Sample {
		if _, ok := v.(string); !ok {
			typed++
		}
		if v == "" || v == nil {
			t.Errorf("%s: an empty value is in the sample", name)
		}
	}
	if typed == 0 {
		t.Fatalf("sample %#v has only texts: the typing is not tried", in.Verified.Sample)
	}
	ctx := context.Background()
	id, err := e.Add(ctx, in.Verified.Sample)
	if err != nil {
		t.Fatalf("the sample is not accepted: %v", err)
	}
	got, err := e.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range in.Verified.Sample {
		if !reflect.DeepEqual(got[name], v) {
			t.Errorf("%s: sample %#v (%T), Get %#v (%T)", name, v, v, got[name], got[name])
		}
	}
}

// TestFakeOffered: relation fields offer the entries of the related list.
func TestFakeOffered(t *testing.T) {
	_, c := setup(t, opnsensetest.Config{})
	e, err := c.Entries(networks)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	areas, err := c.Entries("quagga/ospfsettings#areas.area")
	if err != nil {
		t.Fatal(err)
	}
	related := 0
	for name, f := range e.Info().Fields {
		if len(f.Relations) == 0 || f.Relations[0].Items != "areas.area" {
			continue
		}
		related++
		before, err := e.OfferedOptions(ctx, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		id, err := areas.Add(ctx, opnsense.Values{"id": "0.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		after, err := e.OfferedOptions(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != len(before)+1 || after[len(after)-1].Value != id && !hasOption(after, id) {
			t.Errorf("%s: offered %v after adding area %s", name, after, id)
		}
		// the firewall refuses a reference to an entry that does not exist
		if _, err := e.Add(ctx, opnsense.Values{name: id, "ipaddr": "192.0.2.0", "netmask": "24"}); err != nil {
			t.Fatalf("%s: a valid entry was refused: %v", name, err)
		}
		_, err = e.Add(ctx, opnsense.Values{name: "00000000-0000-4000-8000-999999999999", "ipaddr": "192.0.2.0", "netmask": "24"})
		var val *opnsense.ErrValidation
		if !errors.As(err, &val) || len(val.Fields) != 1 || (firstKey(val.Fields) != name && !strings.HasSuffix(firstKey(val.Fields), "."+name)) {
			t.Errorf("%s: want a refusal naming only %s, got %v", name, name, err)
		}
	}
	if related == 0 {
		t.Fatal("no field relates to areas: the test checks nothing")
	}
}

// TestFakeOfferedFilters: a relation offers only the entries that pass its
// filters, as the firewall does; a filter without a Go pattern passes.
func TestFakeOfferedFilters(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range data.Docs["os-frr"].Resources[networks].Fields["area"] {
		for i := range f.Relations {
			f.Relations[i].Filters = []capability.Filter{{Field: "type", PHP: "/^stub/", Pattern: "^stub"}, {Field: "id", PHP: "/^(?!9)/"}}
		}
	}
	_, c := setup(t, opnsensetest.Config{Data: data})
	ctx := context.Background()
	areas, err := c.Entries("quagga/ospfsettings#areas.area")
	if err != nil {
		t.Fatal(err)
	}
	stub, err := areas.Add(ctx, opnsense.Values{"id": "0.0.0.1", "type": "stub"})
	if err != nil {
		t.Fatal(err)
	}
	nssa, err := areas.Add(ctx, opnsense.Values{"id": "0.0.0.2", "type": "nssa"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := c.Entries(networks)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := e.OfferedOptions(ctx, "area")
	if err != nil {
		t.Fatal(err)
	}
	if !hasOption(opts, stub) || hasOption(opts, nssa) {
		t.Errorf("offered %v; want %s (stub), not %s (nssa)", opts, stub, nssa)
	}
	if _, err := e.Add(ctx, opnsense.Values{"area": nssa, "ipaddr": "192.0.2.0", "netmask": "24"}); err == nil {
		t.Error("a reference to an entry the filter excludes was accepted")
	}
}

// TestTemplateParam: the template of a new entry is the get without an
// id whatever the id parameter is called (interface assignments: ifname);
// without an optional id there is none, and the client says so.
func TestTemplateParam(t *testing.T) {
	for _, c := range []struct {
		param string
		ok    bool
	}{{"uuid?", true}, {"ifname?", true}, {"uuid", false}} {
		data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range data.Docs["os-frr"].Resources[networks].API {
			a.Operations["get"].Params = []string{c.param}
		}
		_, cl := setup(t, opnsensetest.Config{Data: data})
		e, err := cl.Entries(networks)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.OfferedOptions(context.Background(), "area")
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), "offers no template")) {
			t.Errorf("get(%s): %v", c.param, err)
		}
	}
}

func firstKey(m map[string]string) string {
	for k := range m {
		return k
	}
	return ""
}

func hasOption(opts []opnsense.Option, v string) bool {
	for _, o := range opts {
		if o.Value == v {
			return true
		}
	}
	return false
}

// TestFakeHelpers: the default core is the newest release in the data;
// Settings, Change and Applied show what happened on the fake.
func TestFakeHelpers(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	fw := opnsensetest.New(t, opnsensetest.Config{Data: data, Plugins: map[string]string{"os-frr": "2.1"}})
	newest := ""
	for _, r := range data.Catalog.Releases {
		if newest == "" || capability.CompareVersions(r.Release, newest) > 0 {
			newest = r.Release
		}
	}
	if fw.Core() != newest {
		t.Errorf("default core %s, want the newest release %s", fw.Core(), newest)
	}
	fw2, c2 := setup(t, opnsensetest.Config{})
	s, _ := c2.Settings(settingsID)
	if err := s.Set(context.Background(), opnsense.Values{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if fw2.Settings(settingsID)["enabled"] != "1" {
		t.Errorf("stored settings %v", fw2.Settings(settingsID))
	}
	if fw2.Applied("/api/quagga/service/reconfigure") != 1 {
		t.Errorf("applied %d times", fw2.Applied("/api/quagga/service/reconfigure"))
	}
	fw2.Change(settingsID, "", "enabled", "0")
	v, _ := s.Get(context.Background())
	if v["enabled"] != false {
		t.Errorf("settings changed elsewhere read as %v", v["enabled"])
	}
	if fw2.Settings("no/such") != nil || fw2.Entries("no/such") != nil {
		t.Error("an unknown resource has data")
	}
}

// TestFakeHTTP: OPNsense's answers to bad requests, set of an unknown UUID
// (creates the entry), toggle, delete of an unknown entry.
func TestFakeHTTP(t *testing.T) {
	fw, c := setup(t, opnsensetest.Config{})
	ctx := context.Background()
	call := func(method, path string, body any) map[string]any {
		var out map[string]any
		_ = c.Call(ctx, method, path, body, &out)
		return out
	}
	if err := c.Call(ctx, "GET", "/api/no/such/endpoint", nil, nil); err == nil {
		t.Error("unknown endpoint answered")
	}
	id := "00000000-0000-4000-8000-000000000777"
	if r := call("POST", "/api/quagga/ospfsettings/setNeighbor/"+id, map[string]any{"neighbor": map[string]any{"address": "192.0.2.7", "x": map[string]any{"nested": "ignored"}}}); r["result"] != "saved" {
		t.Fatalf("set of an unknown uuid: %v", r)
	}
	if fw.Entries(neighbors)[id]["address"] != "192.0.2.7" {
		t.Error("set of an unknown uuid did not create the entry")
	}
	before := fw.Entries(neighbors)[id]["enabled"]
	call("POST", "/api/quagga/ospfsettings/toggleNeighbor/"+id, nil)
	if after := fw.Entries(neighbors)[id]["enabled"]; after == before {
		t.Errorf("toggle left enabled at %q", after)
	}
	call("POST", "/api/quagga/ospfsettings/toggleNeighbor/"+id+"/1", nil)
	if fw.Entries(neighbors)[id]["enabled"] != "1" {
		t.Error("toggle to 1")
	}
	if r := call("POST", "/api/quagga/ospfsettings/toggleNeighbor/00000000-0000-4000-8000-000000000999", nil); r["result"] != "not found" {
		t.Errorf("toggle of an unknown entry: %v", r)
	}
	if r := call("POST", "/api/quagga/ospfsettings/delNeighbor/00000000-0000-4000-8000-000000000999", nil); r["result"] != "not found" {
		t.Errorf("delete of an unknown entry: %v", r)
	}
	if r := call("GET", "/api/quagga/ospfsettings/getNeighbor", nil); r["neighbor"] == nil {
		t.Errorf("blank template: %v", r)
	}
	// wrong credentials and a GET with a body type, as OPNsense answers them
	for _, tc := range []struct {
		key, ctype string
		want       int
	}{{"wrong", "", 401}, {opnsensetest.Key, "application/json", 400}} {
		req, _ := http.NewRequest("GET", fw.URL()+"/api/core/firmware/status", nil)
		req.SetBasicAuth(tc.key, opnsensetest.Secret)
		if tc.ctype != "" {
			req.Header.Set("Content-Type", tc.ctype)
		}
		resp, err := insecure().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%+v: status %d", tc, resp.StatusCode)
		}
	}
}

// insecure is an HTTP client for raw requests to the fake (its
// certificate is self-signed; the client under test pins it).
func insecure() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- local test server
}

// TestWriteAnswers: an endpoint that does not answer {"result": "saved"}
// is understood as the data describes it, a refusal included; without the
// description the same answer is not taken for success.
func TestWriteAnswers(t *testing.T) {
	const settings = "quagga/ospfsettings"
	ctx := context.Background()
	for name, a := range map[string]*capability.Answer{
		"another key (core/firmware)":           {Key: "status", Saved: "ok", Failed: "failure"},
		"anything but failed (os-zerotier)":     {Key: "result", Failed: "failed"},
		"the base class's answer, no statement": nil,
	} {
		t.Run(name, func(t *testing.T) {
			data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
			if err != nil {
				t.Fatal(err)
			}
			for _, api := range data.Docs["os-frr"].Resources[settings].API {
				api.Operations["set"].Answer = a
			}
			_, c := setup(t, opnsensetest.Config{Data: data})
			s, err := c.Settings(settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Set(ctx, opnsense.Values{"enabled": true}); err != nil {
				t.Errorf("stored: %v", err)
			}
		})
	}
	a := &capability.Answer{Key: "status", Saved: "ok", Failed: "failure"}
	open := &capability.Answer{Key: "result", Failed: "failed"}
	for _, tc := range []struct {
		a              *capability.Answer
		resp           map[string]any
		saved, refused bool
	}{
		{a, map[string]any{"status": "ok"}, true, false},
		{a, map[string]any{"status": "failure", "status_msg": []any{"x"}}, false, true},
		{a, map[string]any{"result": "saved"}, false, false},
		{a, map[string]any{"status": "unknown"}, false, false},
		{open, map[string]any{"result": "OK"}, true, false},
		{open, map[string]any{"result": "failed"}, false, true},
		{open, map[string]any{}, false, false},
		{nil, map[string]any{"result": "saved"}, true, false},
		{nil, map[string]any{"status": "ok"}, false, false},
	} {
		if s, r := tc.a.Judge(tc.resp); s != tc.saved || r != tc.refused {
			t.Errorf("%+v %v: saved %v refused %v", tc.a, tc.resp, s, r)
		}
	}
}

// TestEmptyFilled: a required field the firewall fills (empty_filled) may
// be left out or empty; what it chose is read back, and Info does not call
// the field required.
func TestEmptyFilled(t *testing.T) {
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range data.Docs["os-frr"].Resources[neighbors].Fields["pollinterval"] {
		f.Required, f.EmptyFilled = true, true
	}
	_, c := setup(t, opnsensetest.Config{Data: data})
	e, _ := c.Entries(neighbors)
	ctx := context.Background()
	for _, v := range []opnsense.Values{{"address": "192.0.2.1"}, {"address": "192.0.2.2", "pollinterval": ""}} {
		id, err := e.Add(ctx, v)
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		got, err := e.Get(ctx, id)
		if err != nil || got["pollinterval"] == nil {
			t.Errorf("%v: not filled: %v %v", v, got, err)
		}
	}
	if f := e.Info().Fields["pollinterval"]; f.Required || !f.EmptyFilled {
		t.Errorf("info: %+v", f)
	}

	// a firewall that leaves it empty
	_, c = setup(t, opnsensetest.Config{Data: data, Drop: func(_, field string) bool { return field == "pollinterval" }})
	e, _ = c.Entries(neighbors)
	var na *opnsense.ErrNotApplied
	if _, err := e.Add(ctx, opnsense.Values{"address": "192.0.2.3", "pollinterval": ""}); !errors.As(err, &na) || na.Diffs[0].Cause != opnsense.CauseNotFilled {
		t.Errorf("left empty: %v", err)
	}
}

// TestFakeRows: a list of objects (os-nginx's ACL and SNI map; here made
// from an os-frr field) is stored as its JSON text and shown as objects on
// get, as OPNsense does; a member that refers to an entry must name one
// the firewall has.
func TestFakeRows(t *testing.T) {
	fw, c, a := rowsSetup(t, false)
	ctx := context.Background()
	e, err := c.Entries(networks)
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]string{{"area": a, "kind": "b"}, {"area": a, "kind": "a"}}
	id, err := e.Add(ctx, opnsense.Values{"area": a, "ipaddr": "192.0.2.0", "netmask": "24", "ranges": rows})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got["ranges"], rows) {
		t.Errorf("get: %#v, want %#v", got["ranges"], rows)
	}
	if s := fw.Entries(networks)[id]["ranges"]; !strings.HasPrefix(s, `[{"area":`) {
		t.Errorf("stored %q, want the JSON text", s)
	}
	_, err = e.Add(ctx, opnsense.Values{"area": a, "ipaddr": "192.0.2.0", "netmask": "24",
		"ranges": []map[string]string{{"area": "00000000-0000-4000-8000-999999999999", "kind": "a"}}})
	var val *opnsense.ErrValidation
	if !errors.As(err, &val) || !strings.HasSuffix(firstKey(val.Fields), "ranges") {
		t.Errorf("a member naming no entry: %v", err)
	}
}

// rowsSetup: a fake with an os-frr network list that has a list of objects
// "ranges" (members area, a relation, and kind, options a and b), its set
// with the gap rows-left when left, and an area a to name.
func rowsSetup(t *testing.T, left bool) (*opnsensetest.Firewall, *opnsense.Client, string) {
	t.Helper()
	return rowsSetupUse(t, left, areaUse(capability.FieldEffect{Field: "area", Effect: capability.EffectRefused}))
}

// rowsSetupUse: rowsSetup with what deleting an area does to the networks
// that name it (the in_use of the area's delete in every version; nil:
// the data does not say).
func rowsSetupUse(t *testing.T, left bool, u *capability.InUse) (*opnsensetest.Firewall, *opnsense.Client, string) {
	t.Helper()
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	res := data.Docs["os-frr"].Resources[networks]
	var area *capability.Field
	for _, f := range res.Fields["area"] {
		if len(f.Relations) > 0 {
			area = f
		}
	}
	if area == nil {
		t.Fatal("area relates to nothing: the test checks nothing")
	}
	ranges := area.Clone() // in the same versions
	ranges.Type, ranges.Base, ranges.ReadShape, ranges.Required, ranges.Relations = "TextField", "TextField", "rows", false, nil
	ranges.Rows = &capability.Rows{Items: "range", Fields: map[string]*capability.Field{
		"area": {Type: "ModelRelationField", Required: true, Relations: area.Relations},
		"kind": {Type: "OptionField", Required: true, Options: []capability.Option{{Value: "a"}, {Value: "b"}}}}}
	res.Fields["ranges"] = []*capability.Field{ranges}
	for _, api := range data.Docs["os-frr"].Resources["quagga/ospfsettings#areas.area"].API {
		if del := api.Operations["del"]; del != nil {
			del.InUse = u
		}
	}
	if left {
		for _, api := range res.API {
			if set := api.Operations["set"]; set != nil {
				set.Gaps = append(set.Gaps, capability.GapRowsLeft)
			}
		}
	}
	fw, c := setup(t, opnsensetest.Config{Data: data})
	ctx := context.Background()
	areas, err := c.Entries("quagga/ospfsettings#areas.area")
	if err != nil {
		t.Fatal(err)
	}
	a, err := areas.Add(ctx, opnsense.Values{"id": "0.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	return fw, c, a
}

// TestRowsLeftOnSet: where the set of a list of objects leaves the replaced
// objects stored (gap rows-left), Info says so for that field, and Set sends
// the list only when it changed, so a change of another field leaves
// nothing behind. Without the gap the field is not marked.
func TestRowsLeftOnSet(t *testing.T) {
	_, plain, _ := rowsSetup(t, false)
	if e, _ := plain.Entries(networks); e.Info().Fields["ranges"].LeftOnSet {
		t.Error("marked without the gap")
	}
	fw, c, a := rowsSetup(t, true)
	ctx := context.Background()
	e, err := c.Entries(networks)
	if err != nil {
		t.Fatal(err)
	}
	if in := e.Info(); !in.Fields["ranges"].LeftOnSet || in.Fields["area"].LeftOnSet {
		t.Errorf("ranges %v, area %v: want only the list of objects marked", in.Fields["ranges"].LeftOnSet, in.Fields["area"].LeftOnSet)
	}
	rows := []map[string]string{{"area": a, "kind": "b"}, {"area": a, "kind": "a"}}
	vals := opnsense.Values{"area": a, "ipaddr": "192.0.2.0", "netmask": "24", "ranges": rows}
	id, err := e.Add(ctx, vals)
	if err != nil {
		t.Fatal(err)
	}
	// rangesSent: the last set's body holds the list
	rangesSent := func() bool {
		rs := fw.Requests()
		for i := len(rs) - 1; i >= 0; i-- {
			if strings.Contains(rs[i].Path, "/set") {
				for _, w := range rs[i].Body {
					if obj, ok := w.(map[string]any); ok {
						_, has := obj["ranges"]
						return has
					}
				}
			}
		}
		t.Fatal("no set sent")
		return false
	}
	vals["netmask"] = "25"
	if err := e.Set(ctx, id, vals); err != nil {
		t.Fatal(err)
	}
	if rangesSent() {
		t.Error("an unchanged list of objects was sent with a change of another field")
	}
	vals["ranges"] = rows[:1]
	if err := e.Set(ctx, id, vals); err != nil {
		t.Fatal(err)
	}
	if !rangesSent() {
		t.Error("a changed list of objects was not sent")
	}
	if got, _ := e.Get(ctx, id); !reflect.DeepEqual(got["ranges"], rows[:1]) || fmt.Sprint(got["netmask"]) != "25" {
		t.Errorf("after the sets: %v", got)
	}
}

// TestDeleteRefused: deleting an entry another entry refers to is refused by
// the firewall with a message of its own (HTTP 500, errorTitle and
// errorMessage naming the referrer). Delete reports ErrDeleteRefused with
// that message, not an unknown outcome, the entry stays, and nothing is
// pending; once the referrer is gone the deletion succeeds. An HTTP 500
// without such a message stays an unknown outcome.
func TestDeleteRefused(t *testing.T) {
	fw, c, a := rowsSetup(t, false)
	ctx := context.Background()
	nets, err := c.Entries(networks)
	if err != nil {
		t.Fatal(err)
	}
	n, err := nets.Add(ctx, opnsense.Values{"area": a, "ipaddr": "192.0.2.0", "netmask": "24"})
	if err != nil {
		t.Fatal(err)
	}
	areas, err := c.Entries("quagga/ospfsettings#areas.area")
	if err != nil {
		t.Fatal(err)
	}
	err = areas.Delete(ctx, a)
	var refused *opnsense.ErrDeleteRefused
	if !errors.As(err, &refused) {
		t.Fatalf("delete of an area in use: %v, want ErrDeleteRefused", err)
	}
	if errors.Is(err, opnsense.ErrOutcomeUnknown) {
		t.Errorf("a refused deletion is an unknown outcome: %v", err)
	}
	if !strings.Contains(err.Error(), "in use by") || !strings.Contains(err.Error(), n) {
		t.Errorf("the message does not name the referrer: %v", err)
	}
	if fw.Entries("quagga/ospfsettings#areas.area")[a] == nil {
		t.Error("the area was deleted")
	}
	if p := c.Pending(); len(p) > 0 {
		t.Errorf("pending after a refused deletion: %v", p)
	}
	if err := nets.Delete(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := areas.Delete(ctx, a); err != nil {
		t.Errorf("delete after the referrer is gone: %v", err)
	}

	// a message, and the entry is gone: the outcome stays unknown
	raised, c2 := setup(t, opnsensetest.Config{Raise: func(method, path string) bool { return method == "POST" && strings.Contains(path, "/del") }})
	nb, err := c2.Entries(neighbors)
	if err != nil {
		t.Fatal(err)
	}
	h, err := nb.Add(ctx, opnsense.Values{"address": "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := nb.Delete(ctx, h); !errors.Is(err, opnsense.ErrOutcomeUnknown) || errors.As(err, &refused) {
		t.Errorf("deleted, then an error message: %v, want an unknown outcome", err)
	}
	if len(raised.Entries(neighbors)) != 0 || len(c2.Pending()) == 0 {
		t.Errorf("the deletion is not saved and pending: %d entries, pending %v", len(raised.Entries(neighbors)), c2.Pending())
	}
}

// TestDeleteFollowsData: deleting an area does to the networks that name
// it what the data says (in_use of the delete), and Info tells the
// network's field the same beforehand: refused, the networks deleted with
// it, the area removed from their field, or, without a statement, the
// area deleted and the networks left as they are.
func TestDeleteFollowsData(t *testing.T) {
	ctx := context.Background()
	area := func(effect string) capability.FieldEffect {
		return capability.FieldEffect{Field: "area", Effect: effect}
	}
	for _, tc := range []struct {
		name       string
		use        *capability.InUse
		onDelete   string
		withOthers string
		onApply    bool
		refused    bool
		network    string // what is left of the network: "gone", or its area
		applied    string // after the area's apply
	}{
		{"refused", areaUse(area(capability.EffectRefused)), opnsense.OnDeleteRefused, opnsense.OnDeleteRefused, false, true, "area", "area"},
		{"deleted", areaUse(area(capability.EffectDeleted)), opnsense.OnDeleteDeleted, opnsense.OnDeleteDeleted, false, false, "gone", "gone"},
		{"cleared", areaUse(area(capability.EffectCleared)), opnsense.OnDeleteCleared, opnsense.OnDeleteCleared, false, false, "", ""},
		{"kept", areaUse(area(capability.EffectKept)), opnsense.OnDeleteKept, opnsense.OnDeleteKept, false, false, "area", "area"},
		{"refused as the only value", areaUse(capability.FieldEffect{Field: "area", Effect: capability.EffectRefused, OnlyValue: true, Otherwise: capability.EffectKept}),
			opnsense.OnDeleteRefused, opnsense.OnDeleteKept, false, true, "area", "area"},
		{"deleted on the apply", areaUse(capability.FieldEffect{Field: "area", Effect: capability.EffectDeleted, Apply: true}),
			opnsense.OnDeleteDeleted, opnsense.OnDeleteDeleted, true, false, "area", "gone"},
		{"another field only", areaUse(capability.FieldEffect{Field: "other", Effect: capability.EffectDeleted}), "", "", false, false, "area", "area"},
		{"no statement", nil, "", "", false, false, "area", "area"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw, c, a := rowsSetupUse(t, false, tc.use)
			nets, err := c.Entries(networks)
			if err != nil {
				t.Fatal(err)
			}
			rels := nets.Info().Fields["area"].Relations
			if len(rels) == 0 || rels[0].OnDelete != tc.onDelete || rels[0].OnDeleteWithOthers != tc.withOthers || rels[0].OnDeleteOnApply != tc.onApply {
				t.Errorf("Info: area relations %+v, want %q / %q / apply %v", rels, tc.onDelete, tc.withOthers, tc.onApply)
			}
			n, err := nets.Add(ctx, opnsense.Values{"area": a, "ipaddr": "192.0.2.0", "netmask": "24"})
			if err != nil {
				t.Fatal(err)
			}
			// without AutoApply, so an effect of the apply waits for it
			manual, err := opnsense.New(ctx, opnsense.Config{URL: fw.URL(), Key: opnsensetest.Key, Secret: opnsensetest.Secret,
				TLS: opnsense.TLS{PinSHA256: fw.Pin()}, Capabilities: c.Data()})
			if err != nil {
				t.Fatal(err)
			}
			areas, _ := manual.Entries("quagga/ospfsettings#areas.area")
			err = areas.Delete(ctx, a)
			var refused *opnsense.ErrDeleteRefused
			if got := errors.As(err, &refused); got != tc.refused || (!tc.refused && err != nil) {
				t.Fatalf("delete: %v, want refused %v", err, tc.refused)
			}
			left := func() string {
				if e := fw.Entries(networks)[n]; e != nil {
					if e["area"] == a {
						return "area"
					}
					return e["area"]
				}
				return "gone"
			}
			if got := left(); got != tc.network {
				t.Errorf("the network: %q, want %q", got, tc.network)
			}
			if err := areas.Apply(ctx); err != nil {
				t.Fatal(err)
			}
			if got := left(); got != tc.applied {
				t.Errorf("after the apply, the network: %q, want %q", got, tc.applied)
			}
		})
	}
}

// areaUse: the in_use of an area's delete with one statement about the
// networks' field fe.Field (model and list filled in).
func areaUse(fe capability.FieldEffect) *capability.InUse {
	fe.Model, fe.Items = `OPNsense\Quagga\OSPF`, "networks.network"
	return &capability.InUse{Fields: []capability.FieldEffect{fe}}
}
