// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsensetest_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
	"github.com/pipiobjo/opnsense-api-go/opnsense/opnsensetest"
)

const (
	reconfigure = "/api/quagga/service/reconfigure"
	other       = "/api/quagga/diagnostics/collect" // stands for Unbound's reconfigure after a Kea write
	more        = "/api/quagga/service/extra"
)

// TestApplyOthers: an activation of another service (api.apply_others, as
// Unbound's after a Kea reservation) runs after the resource's own, only
// while its condition holds (read from the settings it names), also for a
// write of another resource that shares the activation (Kea's settings and
// reservations), and once per Apply, as does an endpoint two pending
// activations share.
func TestApplyOthers(t *testing.T) {
	ctx := context.Background()
	data, err := capability.Load(os.DirFS("../capability/testdata/catalog"))
	if err != nil {
		t.Fatal(err)
	}
	for _, api := range data.Docs["os-frr"].Resources[neighbors].API {
		api.ApplyOthers = []*capability.ApplyOther{{Path: other, Because: "test",
			When: []*capability.When{{Resource: "quagga/ospfsettings", Field: "enabled", Equals: "1"}}}}
	}
	fw, c := setup(t, opnsensetest.Config{Data: data})
	settings, err := c.Settings("quagga/ospfsettings")
	if err != nil {
		t.Fatal(err)
	}
	nbrs, err := c.Entries(neighbors)
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Set(ctx, opnsense.Values{"enabled": "0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := nbrs.Add(ctx, opnsense.Values{"address": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if n := fw.Applied(other); n != 0 {
		t.Fatalf("condition off: the other service activated %d times", n)
	}
	if err := settings.Set(ctx, opnsense.Values{"enabled": "1"}); err != nil {
		t.Fatal(err)
	}
	if n := fw.Applied(other); n != 1 {
		t.Errorf("condition on, a write of the settings (sharing the neighbours' activation): %d activations, want 1", n)
	}
	if _, err := nbrs.Add(ctx, opnsense.Values{"address": "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	if n := fw.Applied(other); n != 2 {
		t.Errorf("condition on, a neighbour added: %d activations, want 2", n)
	}

	// manual: two pending activations that share the apply endpoint
	for _, api := range data.Docs["os-frr"].Resources["quagga/ospfsettings#areas.area"].API {
		api.ApplyMore = []string{more}
	}
	manual, err := opnsense.New(ctx, opnsense.Config{URL: fw.URL(), Key: opnsensetest.Key, Secret: opnsensetest.Secret,
		TLS: opnsense.TLS{PinSHA256: fw.Pin()}, Capabilities: data})
	if err != nil {
		t.Fatal(err)
	}
	mn, _ := manual.Entries(neighbors)
	ma, _ := manual.Entries("quagga/ospfsettings#areas.area")
	if _, err := mn.Add(ctx, opnsense.Values{"address": "192.0.2.3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ma.Add(ctx, opnsense.Values{"id": "0.0.0.7"}); err != nil {
		t.Fatal(err)
	}
	if p := strings.Join(manual.Pending(), " | "); !strings.Contains(p, reconfigure+" +"+other) || !strings.Contains(p, reconfigure+" "+more) {
		t.Errorf("pending %q, want the neighbours' activation with the other service marked + and the areas' with its further action", p)
	}
	before, beforeOther := fw.Applied(reconfigure), fw.Applied(other)
	if err := manual.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if n := fw.Applied(reconfigure) - before; n != 1 {
		t.Errorf("the shared apply endpoint ran %d times in one Apply, want 1", n)
	}
	if n := fw.Applied(other) - beforeOther; n != 1 || fw.Applied(more) != 1 {
		t.Errorf("other service %d, further action %d; want 1 each", n, fw.Applied(more))
	}
}
