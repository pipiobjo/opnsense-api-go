// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"errors"
	"os"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Claim (README): Info describes a resource as a provider needs it, from
// the data: write-only, server-set and runtime-required fields, other
// resources on the same stored data, the verification result. The values
// are copies: changing them changes nothing in the client.
// Claim: a default the model gets wrong (gap invalid-default) is not
// offered as a default; the firewall refuses to save it.
func TestFieldInfoInvalidDefault(t *testing.T) {
	d := "udp"
	f := &capability.Field{Type: "OptionField", Base: "BaseListField", Default: &d, Options: []capability.Option{{Value: "udp4"}}}
	if fi := fieldInfo("transport", f, nil, nil); fi.Default == nil || *fi.Default != "udp" {
		t.Fatalf("valid default dropped: %+v", fi.Default)
	}
	f.Gaps = []string{capability.GapInvalidDefault}
	fi := fieldInfo("transport", f, nil, nil)
	if fi.Default != nil {
		t.Errorf("Default = %q, want nil for an invalid default", *fi.Default)
	}
	if !fi.StaticOptions || len(fi.Gaps) != 1 {
		t.Errorf("options and gap kept: %+v", fi)
	}
}

func TestInfo(t *testing.T) {
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	frag := frrFragment(t, s)
	r := s.Docs["os-frr"].Resources[neighbors]
	fd := r.FieldFor("description", frag)
	fd.WriteOnly = true
	r.FieldFor("priority", frag).ServerSet = true
	r.SharedWith = []string{"quagga/other"}
	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	in := n.Info()
	if in.ID != neighbors || in.Kind != "entries" || in.Package != "os-frr" || in.Version != "2.1" || in.ReadOnly != "" {
		t.Errorf("info: %+v", in)
	}
	if in.Apply != "/api/quagga/service/reconfigure" {
		t.Errorf("Apply: %q", in.Apply)
	}
	if !in.Updatable {
		t.Error("Updatable: false, the data has a set operation")
	}
	if len(in.SharedWith) != 1 || in.SharedWith[0] != "quagga/other" {
		t.Errorf("SharedWith: %v", in.SharedWith)
	}
	if in.Verified == nil {
		t.Fatal("Verified: nil, the test data has a result for this version")
	}
	addr, desc, prio := in.Fields["address"], in.Fields["description"], in.Fields["priority"]
	if !addr.RuntimeRequired || addr.Type != "NetworkField" || addr.Kind != capability.KindString {
		t.Errorf("address (runtime-required in the data): %+v", addr)
	}
	if !desc.WriteOnly || desc.RuntimeRequired || !prio.ServerSet || prio.Kind != capability.KindInt {
		t.Errorf("description %+v, priority %+v", desc, prio)
	}
	if !desc.Secret || addr.Secret {
		t.Errorf("Secret: a write-only field is one, an address is none: description %+v, address %+v", desc, addr)
	}
	if in.Fields["enabled"].Kind != capability.KindBool {
		t.Errorf("enabled: %+v", in.Fields["enabled"])
	}

	// copies: changing what was returned changes nothing
	in.SharedWith[0] = "x"
	in.Verified.RuntimeRequired[0] = "x"
	n.Fields()["address"].Type = "x"
	n.Fields()["priority"].ServerSet = false
	again := n.Info()
	if again.SharedWith[0] != "quagga/other" || again.Fields["address"].Type != "NetworkField" || !again.Fields["address"].RuntimeRequired {
		t.Errorf("Info or Fields returned shared data: %+v", again)
	}
	var inv *ErrInvalid
	if err := n.Check(Values{"priority": 5}); !errors.As(err, &inv) {
		t.Errorf("a server-set field must stay refused after changing a returned copy: %v", err)
	}

	ro, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s; cfg.ReadOnly = true })
	if err != nil {
		t.Fatal(err)
	}
	rn, _ := ro.Entries(neighbors)
	if rn.Info().ReadOnly == "" {
		t.Error("Info().ReadOnly must say why writes are refused in read-only mode")
	}
}

// Claim (README): Check runs the checks of a write without sending: a
// provider can refuse a plan before apply.
func TestCheck(t *testing.T) {
	f := newFake(t)
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	s, _ := c.Settings("quagga/ospfsettings")
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	if err := n.Check(Values{"address": "192.0.2.10", "enabled": true, "priority": 3}); err != nil {
		t.Errorf("valid entry: %v", err)
	}
	if err := s.Check(Values{"routerid": "192.0.2.1", "enabled": false}); err != nil {
		t.Errorf("valid settings: %v", err)
	}
	var inv *ErrInvalid
	var fna *ErrFieldNotAvailable
	if err := n.Check(Values{"enabled": "yes"}); !errors.As(err, &inv) {
		t.Errorf("bad boolean: %v", err)
	}
	if err := n.Check(Values{"nosuchfield": "x"}); !errors.As(err, &fna) {
		t.Errorf("unknown field: %v", err)
	}
	if err := s.Check(Values{"enabled": 1}); !errors.As(err, &inv) {
		t.Errorf("settings: integer for a boolean: %v", err)
	}
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if len(calls) != 0 {
		t.Errorf("Check sent requests: %v", calls)
	}
	ro, err := connect(t, f, func(cfg *Config) { cfg.ReadOnly = true })
	if err != nil {
		t.Fatal(err)
	}
	rn, _ := ro.Entries(neighbors)
	if err := rn.Check(Values{"address": "192.0.2.10"}); !errors.Is(err, ErrWriteRefused) || errors.As(err, &inv) {
		t.Errorf("Check in read-only mode, valid values: %v", err)
	}
	// read-only mode still checks the values (a read-only tool validates a
	// configuration)
	if err := rn.Check(Values{"enabled": "yes"}); !errors.Is(err, ErrWriteRefused) || !errors.As(err, &inv) {
		t.Errorf("Check in read-only mode, invalid values: %v", err)
	}
	rs, _ := ro.Settings("quagga/ospfsettings")
	if err := rs.Check(Values{"enabled": 1}); !errors.Is(err, ErrWriteRefused) || !errors.As(err, &inv) {
		t.Errorf("settings Check in read-only mode, invalid values: %v", err)
	}
}

// Claim (README, P4 of the spec's requirements): WriteVerified is true
// only where writing was tested on data describing this version. A result
// that is not "ok", a settings result that only wrote the current value
// back (no restore step), and a version the data does not have
// (Assumed) are not.
func TestWriteVerified(t *testing.T) {
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	frag := frrFragment(t, s)
	res := s.Docs["os-frr"].Resources
	f := newFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	in := n.Info()
	tested := res[neighbors].Verified[frag].Release // the release the data's test ran on
	if !in.WriteVerified() || in.VerifiedOn() != tested || in.Verified.SameDefinition || in.Assumed {
		t.Errorf("neighbors (add, set, del read back on %s): %+v", tested, in.Verified)
	}
	st, _ := c.Settings("quagga/ospfsettings")
	res["quagga/ospfsettings"].Verified[frag].Steps = []string{"set", "read-back"} // as before generator 0.10.0
	if st.Info().Verified.Write != VerifyOK || st.Info().WriteVerified() {
		t.Error("settings written back with their current value only (steps set, read-back) are not write-verified")
	}
	res["quagga/ospfsettings"].Verified[frag].Steps = []string{"set", "read-back", "restore", "read-back-restore"}
	if !st.Info().WriteVerified() {
		t.Error("settings changed and restored are write-verified")
	}
	// format 1 lists of values (spec docs/capabilities.md): a step this
	// client does not know is ignored, a status it does not know is no pass
	res["quagga/ospfsettings"].Verified[frag].Steps = []string{"set", "read-back", "x-future-step", "restore", "read-back-restore"}
	if !st.Info().WriteVerified() {
		t.Error("an unknown step changed the level")
	}
	res["quagga/ospfsettings"].Verified[frag].Write = "x-future-status"
	if st.Info().WriteVerified() {
		t.Error("an unknown write status counted as a pass")
	}
	res["quagga/ospfsettings"].Verified[frag].Write = VerifyOK
	v := res[neighbors].Verified[frag]
	v.Write = capability.StatusSkipped
	if n.Info().WriteVerified() || n.Info().VerifiedOn() != tested {
		t.Error("write skipped: read tested, not write-verified")
	}
	v.Write, v.Read = VerifyOK, VerifyKnownGap
	if n.Info().WriteVerified() {
		t.Error("read known-gap: not write-verified")
	}
	v.Read, v.SameDefinitionAs = VerifyOK, "0123456789abcdef"
	if in := n.Info(); !in.Verified.SameDefinition || !in.WriteVerified() {
		t.Errorf("carried result of an identical definition: %+v", in.Verified)
	}
	delete(res[neighbors].Verified, frag)
	n, _ = c.Entries(neighbors) // bound anew: the result is looked up on binding
	if in := n.Info(); in.Verified != nil || in.WriteVerified() || in.VerifiedOn() != "" {
		t.Errorf("not tested: %+v", in.Verified)
	}

	// a plugin version the data has never seen: its nearest data is used,
	// and that data's result is not this version's
	f2 := newFake(t)
	f2.plugins["os-frr"] = "2.9"
	c2 := mustConnect(t, f2)
	n2, err := c2.Entries(neighbors)
	if err != nil {
		t.Fatal(err)
	}
	if in := n2.Info(); !in.Assumed || in.WriteVerified() || in.Verified == nil {
		t.Errorf("assumed version: Assumed %v, WriteVerified %v, Verified %+v", in.Assumed, in.WriteVerified(), in.Verified)
	}
}

// TestFieldInfoCase: the case and the conversion the firewall stores a
// value with reach FieldInfo, and whether a list keeps its order.
func TestFieldInfoCase(t *testing.T) {
	f := &capability.Field{Type: "TextField", Base: "TextField", Limits: &capability.Limits{Case: capability.CaseLower}}
	if fi := fieldInfo("size", f, nil, nil); fi.Case != capability.CaseLower {
		t.Errorf("Case = %q", fi.Case)
	}
	if fi := fieldInfo("size", &capability.Field{Type: "TextField"}, nil, nil); fi.Case != "" {
		t.Errorf("Case without limits = %q", fi.Case)
	}
	n := &capability.Field{Type: "NetworkField", Base: "BaseSetField", Multiple: true,
		List: &capability.List{Separator: ",", Ordered: true}, Limits: &capability.Limits{Write: capability.WriteLowerTrim}}
	if fi := fieldInfo("dns", n, nil, nil); fi.Write != capability.WriteLowerTrim || !fi.Ordered || fi.CustomWrite {
		t.Errorf("Write %q, Ordered %v, CustomWrite %v", fi.Write, fi.Ordered, fi.CustomWrite)
	}
	n.List.Ordered = false
	if fi := fieldInfo("dns", n, nil, nil); fi.Ordered {
		t.Error("a list whose order the firewall does not keep is ordered")
	}
}

// TestInfoUpdatable: without a set operation in the version (a set the
// data does not describe) Info says the entry cannot be changed in place.
func TestInfoUpdatable(t *testing.T) {
	s, err := capability.Load(os.DirFS("capability/testdata/catalog")) // private copy
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range s.Docs["os-frr"].Resources[neighbors].API {
		delete(a.Operations, "set")
	}
	c, err := connect(t, newFake(t), func(cfg *Config) { cfg.Capabilities = s })
	if err != nil {
		t.Fatal(err)
	}
	n, _ := c.Entries(neighbors)
	if n.Info().Updatable {
		t.Error("Updatable: true without a set operation")
	}
}
