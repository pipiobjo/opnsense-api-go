// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
	"github.com/pipiobjo/opnsense-api-go/opnsense/opnsensetest"
)

// keyedData: a gif tunnel list whose add fills the device name gifif
// itself, and a list whose field if names a tunnel by that key, as an
// interface assignment does (relation key gifif), and a loopback-style
// list named "lo" and its key.
func keyedData(t *testing.T) *capability.Set {
	t.Helper()
	s := data(t)
	core := *s.Docs[capability.CorePackage]
	all := capability.In{All: true}
	frags := slices.Sorted(maps.Keys(core.Fragments))
	field := func(typ string) []*capability.Field {
		return []*capability.Field{{In: all, Type: typ, Base: typ}}
	}
	ops := func(ctl, wrapper string, computed ...string) map[string]*capability.Operation {
		p := "/api/interfaces/" + ctl + "/"
		return map[string]*capability.Operation{
			"get":    {Path: p + "getItem", Methods: []string{"GET"}, Params: []string{"uuid?"}, Wrapper: wrapper, Source: "base-call"},
			"add":    {Path: p + "addItem", Methods: []string{"POST"}, Wrapper: wrapper, Source: "base-call", Computed: computed},
			"set":    {Path: p + "setItem", Methods: []string{"POST"}, Params: []string{"uuid"}, Wrapper: wrapper, Source: "base-call"},
			"del":    {Path: p + "delItem", Methods: []string{"POST"}, Params: []string{"uuid"}, Source: "base-call"},
			"search": {Path: p + "searchItem", Methods: []string{"GET", "POST"}, Source: "base-call"},
		}
	}
	dev := field("TextField")
	dev[0].Base, dev[0].ReadShape, dev[0].Limits = "BaseListField", "select", &capability.Limits{Offered: true}
	dev[0].Relations = []capability.Relation{
		{Source: "OPNsense.Interfaces.Gif", Items: "gif", Key: "gifif"},
		{Source: "OPNsense.Interfaces.Loopback", Items: "loopback", Key: "deviceId", Prefix: "lo"},
	}
	core.Resources = map[string]*capability.Resource{
		"interfaces/gif_settings#gif": {Kind: "entries", In: frags, API: []*capability.API{{In: all, Model: `OPNsense\Interfaces\Gif`, ModelPath: "gif",
			Wrapper: "gif", Operations: ops("gif_settings", "gif", "gifif")}},
			Fields: map[string][]*capability.Field{"descr": field("TextField"), "gifif": field("TextField")}},
		"interfaces/loopback_settings#loopback": {Kind: "entries", In: frags, API: []*capability.API{{In: all, Model: `OPNsense\Interfaces\Loopback`, ModelPath: "loopback",
			Wrapper: "loopback", Operations: ops("loopback_settings", "loopback")}},
			Fields: map[string][]*capability.Field{"descr": field("TextField"), "deviceId": field("TextField")}},
		"interfaces/user#user": {Kind: "entries", In: frags, API: []*capability.API{{In: all, Model: `OPNsense\Interfaces\User`, ModelPath: "user",
			Wrapper: "user", Operations: ops("user", "user")}},
			Fields: map[string][]*capability.Field{"descr": field("TextField"), "if": dev}},
	}
	docs := maps.Clone(s.Docs)
	docs[capability.CorePackage] = &core
	return &capability.Set{Catalog: s.Catalog, Docs: docs}
}

// Claim: the fake firewall offers the entries of a relation with a key by
// that key, with the relation's prefix and suffix, as OPNsense's field
// classes do (an assignment names a gif tunnel by its device gifif, a
// loopback as "lo" and its deviceId), and not by their UUID.
func TestFakeOffersByKey(t *testing.T) {
	ctx := context.Background()
	_, c := forms(t, opnsensetest.Config{Data: keyedData(t)})
	gifs, loops, users := entries(t, c, "interfaces/gif_settings#gif"), entries(t, c, "interfaces/loopback_settings#loopback"), entries(t, c, "interfaces/user#user")
	gid, err := gifs.Add(ctx, Values{"descr": "tunnel"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := gifs.Get(ctx, gid)
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := g["gifif"].(string)
	if dev == "" {
		t.Fatalf("the add did not fill gifif: %v", g)
	}
	lid, err := loops.Add(ctx, Values{"descr": "loop", "deviceId": "7"})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{dev, "lo7"} {
		if err := users.CheckOffered(ctx, Values{"if": v}); err != nil {
			t.Errorf("%s: %v, want offered", v, err)
		}
	}
	for _, v := range []string{gid, lid, "7"} {
		if err := users.CheckOffered(ctx, Values{"if": v}); err == nil {
			t.Errorf("%s offered, want only the keys", v)
		}
	}
}
