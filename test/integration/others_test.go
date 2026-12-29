// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// TestKeaNamesReachUnbound: with Unbound registering static mappings, the
// name of a Kea reservation resolves after the write's activation, a new
// name replaces the old one, and a deleted one no longer resolves. Kea's own
// reconfigure does not rebuild Unbound; the data's apply_others makes the
// client activate Unbound too (measured on 26.7.11p3 and 26.1.11, 2026-12-29).
func TestKeaNamesReachUnbound(t *testing.T) {
	ctx := context.Background()
	c := clientWith(t, func(cfg *opnsense.Config) { cfg.AutoApply = true })
	unbound, err := c.Settings("unbound/settings")
	if err != nil {
		t.Fatal(err)
	}
	kea, err := c.Settings("kea/dhcpv4")
	if err != nil {
		t.Fatal(err)
	}
	subnets, err := c.Entries("kea/dhcpv4#subnets.subnet4")
	if err != nil {
		t.Fatal(err)
	}
	reservations, err := c.Entries("kea/dhcpv4#reservations.reservation")
	if err != nil {
		t.Fatal(err)
	}
	restore := func(s *opnsense.Settings, fields ...string) {
		old, err := s.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		back := opnsense.Values{}
		for _, f := range fields {
			back[f] = old[f]
		}
		t.Cleanup(func() { _ = s.Set(context.Background(), back) })
	}
	restore(unbound, "general.enabled", "general.regdhcpstatic")
	restore(kea, "general.enabled", "general.interfaces")
	if err := unbound.Set(ctx, opnsense.Values{"general.enabled": "1", "general.regdhcpstatic": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := kea.Set(ctx, opnsense.Values{"general.enabled": "1", "general.interfaces": "lan"}); err != nil {
		t.Fatal(err)
	}
	s, err := subnets.Add(ctx, opnsense.Values{"subnet": "192.0.2.0/24", "description": "names reach unbound"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = subnets.Delete(context.Background(), s) })
	resolves := func(name string) bool {
		var out struct {
			Data []struct{ Name string } `json:"data"`
		}
		if err := c.Call(ctx, "GET", "/api/unbound/diagnostics/listlocaldata", nil, &out); err != nil {
			t.Fatal(err)
		}
		for _, d := range out.Data {
			if strings.HasPrefix(d.Name, name+".") {
				return true
			}
		}
		return false
	}
	r, err := reservations.Add(ctx, opnsense.Values{"subnet": s, "ip_address": "192.0.2.31", "hw_address": "02:00:00:00:00:31", "hostname": "ctkeaname1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reservations.Delete(context.Background(), r) })
	if !resolves("ctkeaname1") {
		t.Fatal("a new reservation's name is not in Unbound's local data after the write's activation")
	}
	if err := reservations.Set(ctx, r, opnsense.Values{"hostname": "ctkeaname2"}); err != nil {
		t.Fatal(err)
	}
	if resolves("ctkeaname1") || !resolves("ctkeaname2") {
		t.Errorf("renamed: old name %v, new name %v; want only the new one", resolves("ctkeaname1"), resolves("ctkeaname2"))
	}
	if err := reservations.Delete(ctx, r); err != nil {
		t.Fatal(err)
	}
	if resolves("ctkeaname2") {
		t.Error("a deleted reservation's name still resolves")
	}
}
