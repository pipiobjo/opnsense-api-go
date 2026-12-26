// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

const (
	assignments = "interfaces/assignment#interface"
	services    = "monit/settings#service"
)

// stagedData: the test data with two resources of the core as the data of
// 26.7.11 describes them: the interface assignments, whose writes wait for
// reconfigure except descr and if (an add), and monit's services, whose
// interface offers assignments with enable (InterfaceField: a missing
// element reads as "0").
func stagedData(t *testing.T, unknown bool) *capability.Set {
	t.Helper()
	s := data(t)
	core := *s.Docs[capability.CorePackage]
	all := capability.In{All: true}
	frags := slices.Sorted(maps.Keys(core.Fragments))
	field := func(typ string) []*capability.Field {
		return []*capability.Field{{In: all, Type: typ, Base: typ}}
	}
	ops := func(module, ctl, noun, wrapper string) map[string]*capability.Operation {
		p := "/api/" + module + "/" + ctl + "/"
		return map[string]*capability.Operation{
			"get":    {Path: p + "get" + noun, Methods: []string{"GET"}, Params: []string{"uuid?"}, Wrapper: wrapper, Source: "base-call"},
			"add":    {Path: p + "add" + noun, Methods: []string{"POST"}, Wrapper: wrapper, Source: "base-call"},
			"set":    {Path: p + "set" + noun, Methods: []string{"POST"}, Params: []string{"uuid"}, Wrapper: wrapper, Source: "base-call"},
			"del":    {Path: p + "del" + noun, Methods: []string{"POST"}, Params: []string{"uuid"}, Source: "base-call"},
			"search": {Path: p + "search" + noun, Methods: []string{"GET", "POST"}, Source: "base-call"},
		}
	}
	staged := &capability.Staged{AddStores: []string{"descr", "if"}, SetStores: []string{"descr", "lock"}}
	if unknown {
		staged = &capability.Staged{AddStores: []string{}, SetStores: []string{}, Unknown: true}
	}
	iface := field("InterfaceField")
	iface[0].Base, iface[0].Limits = "BaseListField", &capability.Limits{Offered: true}
	iface[0].Relations = []capability.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface",
		Filters: []capability.Filter{{Field: "enable", PHP: "/^(?!0).*$/", Pattern: `^.*\n?$`, Unless: "^(?:0)"}}}}
	core.Resources = map[string]*capability.Resource{
		assignments: {Kind: "entries", In: frags, API: []*capability.API{{In: all, Model: `OPNsense\Interfaces\NetworkInterface`, ModelPath: "interface",
			Wrapper: "interface", Apply: "/api/interfaces/assignment/reconfigure", Staged: staged, Operations: ops("interfaces", "assignment", "Item", "interface")}},
			Fields: map[string][]*capability.Field{"descr": field("TextField"), "if": field("TextField"), "enable": field("BooleanField")}},
		services: {Kind: "entries", In: frags, API: []*capability.API{{In: all, Model: `OPNsense\Monit\Monit`, ModelPath: "service",
			Wrapper: "service", Apply: "/api/monit/service/reconfigure", Operations: ops("monit", "settings", "Service", "service")}},
			Fields: map[string][]*capability.Field{"name": field("TextField"), "interface": iface}},
	}
	docs := maps.Clone(s.Docs)
	docs[capability.CorePackage] = &core
	return &capability.Set{Catalog: s.Catalog, Docs: docs}
}

// stagedFake: a firewall with opt1 added (enabled) and not reconfigured:
// monit offers lan and wan only and refuses opt1 as not in the list.
func stagedFake(t *testing.T) *fakeFirewall {
	f := newFake(t)
	f.raw = map[string]string{
		"GET /api/interfaces/assignment/getItem/opt1": `{"interface":{"descr":"dmz","if":{"vtnet2":{"value":"vtnet2","selected":1}},"enable":"1"}}`,
		"GET /api/interfaces/assignment/getItem/00000000-0000-0000-0000-000000000000": `[]`,
		"GET /api/interfaces/assignment/getItem/opt9": `[]`,
		"GET /api/monit/settings/getService": `{"service":{"name":"","interface":{"":{"value":"none","selected":1},"lan":{"value":"LAN","selected":0},"wan":{"value":"WAN","selected":0}}}}`,
		"POST /api/monit/settings/addService": `{"result":"failed","validations":{"service.interface":"Option [opt1] not in list."}}`,
	}
	return f
}

// Claim: a value that names an entry of a resource whose writes wait for
// the apply, saved and not active (an interface assignment monit filters
// on enable), is an *ErrNotActive naming the entry, its resource, the
// apply endpoint and the field the apply stores, before anything is
// written (CheckOffered) and when the firewall refuses it (Add); a value
// no entry has stays the plain not-offered error, and so does every value
// while the data does not know what the add stores.
func TestNotActive(t *testing.T) {
	ctx := context.Background()
	f := stagedFake(t)
	c, err := connect(t, f, func(cfg *Config) { cfg.Capabilities = stagedData(t, false) })
	if err != nil {
		t.Fatal(err)
	}
	e, err := c.Entries(services)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := c.Entries(assignments); a.Info().Staged == nil || !slices.Equal(a.Info().Staged.AddStores, []string{"descr", "if"}) || e.Info().Staged != nil {
		t.Fatalf("Info.Staged: assignments %+v, services %+v", a.Info().Staged, e.Info().Staged)
	}
	want := func(err error, how string) {
		t.Helper()
		var na *ErrNotActive
		if !errors.As(err, &na) || na.Value != "opt1" || na.Related != assignments || na.Field != "interface" ||
			na.Apply != "/api/interfaces/assignment/reconfigure" || !slices.Equal(na.Needs, []string{"enable"}) {
			t.Errorf("%s: %v, want ErrNotActive for opt1", how, err)
			return
		}
		if !strings.Contains(na.Error(), "saved but not active") || !strings.Contains(na.Error(), "activate "+assignments+" first") {
			t.Errorf("%s: message %q", how, na.Error())
		}
	}
	err = e.CheckOffered(ctx, Values{"interface": "opt1"})
	want(err, "CheckOffered")
	var inv *ErrInvalid
	if errors.As(err, &inv) {
		t.Errorf("CheckOffered: also the plain error %v", inv)
	}
	_, err = e.Add(ctx, Values{"name": "svc", "interface": "opt1"})
	want(err, "Add")
	var ve *ErrValidation
	if !errors.As(err, &ve) {
		t.Errorf("Add: the firewall's refusal is lost: %v", err)
	}
	err = e.CheckOffered(ctx, Values{"interface": "opt9"})
	var na *ErrNotActive
	if errors.As(err, &na) || !errors.As(err, &inv) {
		t.Errorf("no such entry: %v, want ErrInvalid only", err)
	}

	f2 := stagedFake(t)
	c2, err := connect(t, f2, func(cfg *Config) { cfg.Capabilities = stagedData(t, true) })
	if err != nil {
		t.Fatal(err)
	}
	e2, _ := c2.Entries(services)
	if err := e2.CheckOffered(ctx, Values{"interface": "opt1"}); errors.As(err, &na) || !errors.As(err, &inv) {
		t.Errorf("unreviewed: %v, want ErrInvalid only", err)
	}
}

// Claim: a relation's filters decide as the class that offers the entries
// tests them: a missing field reads as "0" and is matched, a leading
// negative lookahead (Unless) excludes; with FalsePasses a value PHP reads
// as false passes.
func TestRelationAdmits(t *testing.T) {
	enabled := RelationFilter{Field: "enable", PHP: "/^(?!0).*$/", Pattern: `^.*\n?$`, Unless: "^(?:0)"}
	lenient := enabled
	lenient.FalsePasses = true
	for _, c := range []struct {
		f         RelationFilter
		row       map[string]string
		match, ok bool
	}{
		{enabled, map[string]string{"enable": "1"}, true, true},
		{enabled, map[string]string{"enable": "0"}, false, true},
		{enabled, map[string]string{}, false, true},
		{lenient, map[string]string{}, true, true},
		{RelationFilter{Field: "x", PHP: "/a(?!b)/"}, map[string]string{"x": "ac"}, false, false},
		{RelationFilter{Field: "x", PHP: "/a(?!b)/", FalsePasses: true}, map[string]string{}, true, true},
	} {
		match, ok := Relation{Filters: []RelationFilter{c.f}}.Admits(c.row)
		if match != c.match || ok != c.ok {
			t.Errorf("%+v %v: %v %v, want %v %v", c.f, c.row, match, ok, c.match, c.ok)
		}
	}
}
