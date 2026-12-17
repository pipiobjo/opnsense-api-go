// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// The forms of requests that lose or ignore something when they are not followed
// (claim K15), on a real firewall: the unit tests show that the client follows
// the data, these that the data and the client together keep what they should.

func entriesOf(t *testing.T, c *opnsense.Client, id string) *opnsense.Entries {
	t.Helper()
	e, err := c.Entries(id)
	if err != nil {
		missing(t, err)
	}
	return e
}

// TestPeerKeepsItsInstance: a WireGuard peer stays with its instance when its
// name changes.
func TestPeerKeepsItsInstance(t *testing.T) {
	c, ctx := client(t), context.Background()
	inst := entriesOf(t, c, "wireguard/server#servers.server")
	peers := entriesOf(t, c, "wireguard/client#clients.client")
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	server, err := inst.Add(ctx, opnsense.Values{"name": "keeps", "pubkey": key, "privkey": key, "port": "51999", "tunneladdress": []string{"192.0.2.1/24"}})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Delete(ctx, server)
	peer, err := peers.Add(ctx, opnsense.Values{"name": "peer", "pubkey": key, "tunneladdress": []string{"192.0.2.2/32"}, "servers": []string{server}})
	if err != nil {
		t.Fatal(err)
	}
	defer peers.Delete(ctx, peer)
	if err := peers.Set(ctx, peer, opnsense.Values{"name": "peer2"}); err != nil {
		t.Fatal(err)
	}
	// seen from the other side: the instance lists its peers
	got, err := inst.Get(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := got["peers"].([]string); !slices.Equal(l, []string{peer}) {
		t.Errorf("the instance has the peers %v after a change of the peer's name, want %s", got["peers"], peer)
	}
}

// TestGroupKeepsItsRules: a firewall rule of an interface group stays with it when
// the group's description changes. Without the name in the request OPNsense takes the
// group for renamed to nothing, and the rule holds for every interface.
func TestGroupKeepsItsRules(t *testing.T) {
	c, ctx := client(t), context.Background()
	groups, rules := entriesOf(t, c, "firewall/group#ifgroupentry"), entriesOf(t, c, "firewall/filter#rules.rule")
	group, err := groups.Add(ctx, opnsense.Values{"ifname": "itgroup", "members": []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	defer groups.Delete(ctx, group)
	if err := groups.Apply(ctx); err != nil { // a rule can name it from now on
		t.Fatal(err)
	}
	rule, err := rules.Add(ctx, opnsense.Values{"description": "of the group", "interface": []string{"itgroup"}})
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Delete(ctx, rule)
	if err := groups.Set(ctx, group, opnsense.Values{"descr": "changed"}); err != nil {
		t.Fatal(err)
	}
	if v, err := rules.Get(ctx, rule); err != nil || fmt.Sprint(v["interface"]) != "[itgroup]" {
		t.Errorf("after a change of the group's description the rule holds for %v: %v", v["interface"], err)
	}
}

// TestVirtualIPStaysActive: the address is still on the interface after a change of
// the description and an apply.
func TestVirtualIPStaysActive(t *testing.T) {
	c, ctx := client(t), context.Background()
	e := entriesOf(t, c, "interfaces/vip_settings#vip")
	active := func() bool {
		var v any
		if err := c.Call(ctx, "GET", "/api/diagnostics/interface/getInterfaceConfig", nil, &v); err != nil {
			t.Fatal(err)
		}
		return strings.Contains(fmt.Sprint(v), "192.0.2.77")
	}
	id, err := e.Add(ctx, opnsense.Values{"interface": "lan", "mode": "ipalias", "subnet": "192.0.2.77", "subnet_bits": "32"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Delete(ctx, id); _ = e.Apply(ctx) }()
	if err := e.Apply(ctx); err != nil || !active() {
		t.Fatalf("not active after the apply: %v", err)
	}
	if err := e.Set(ctx, id, opnsense.Values{"descr": "changed"}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(ctx); err != nil || !active() {
		t.Errorf("a change of the description took the address off the interface: %v", err)
	}
}

// TestRuleset: a ruleset that belongs to the firewall is changed by its file name.
func TestRuleset(t *testing.T) {
	c, ctx := client(t), context.Background()
	e := entriesOf(t, c, "ids/settings#files.file")
	ids, err := e.List(ctx)
	if err != nil || len(ids) < 10 {
		t.Fatalf("%d rulesets: %v", len(ids), err)
	}
	id := ids[len(ids)/2]
	for _, on := range []bool{true, false} {
		if err := e.Set(ctx, id, opnsense.Values{"enabled": on}); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if v, err := e.Get(ctx, id); err != nil || v["enabled"] != on {
			t.Errorf("%s: %v %v, want enabled %v", id, v, err, on)
		}
	}
	if err := e.Set(ctx, "no-such.rules", opnsense.Values{"enabled": true}); !errors.Is(err, opnsense.ErrNotFound) {
		t.Errorf("an unknown ruleset: %v", err)
	}
}

// TestRulesetProperty: a list that is read and written as one object.
func TestRulesetProperty(t *testing.T) {
	c, ctx := client(t), context.Background()
	e := entriesOf(t, c, "ids/settings#fileTags.tag")
	ids, err := e.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Set(ctx, "no.such", opnsense.Values{"value": "x"}); !errors.Is(err, opnsense.ErrNotFound) {
		t.Errorf("an unknown property answers saved and is lost: %v", err)
	}
	if len(ids) == 0 {
		// up to 26.1 no ruleset of a firewall without plugins has a property
		if s := c.Instance().Resolved.Series; s != "25.7" && s != "26.1" {
			t.Errorf("series %s lists no property", s)
		}
		return
	}
	before, err := e.Get(ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Set(ctx, ids[0], opnsense.Values{"value": "integration1"}); err != nil {
		t.Fatal(err)
	}
	if err := e.Set(ctx, ids[0], opnsense.Values{"value": before["value"]}); err != nil {
		t.Fatal(err)
	}
}

// TestIssuedAPIKey: the secret reaches the caller, works, and the description is
// given afterwards. The key is made for the user the tests use and deleted.
func TestIssuedAPIKey(t *testing.T) {
	c, ctx := client(t), context.Background()
	if s := c.Instance().Resolved.Series; s == "25.7" || s == "26.1" {
		var none *opnsense.ErrNotAvailable
		if _, err := c.Entries("auth/user_api_key#apikey"); !errors.As(err, &none) {
			t.Errorf("series %s has no list of API keys: %v", s, err)
		}
		return
	}
	e := entriesOf(t, c, "auth/user_api_key#apikey")
	id, once, err := e.AddIssued(ctx, opnsense.Values{"username": "root", "descr": "integration"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := e.Delete(ctx, id); err != nil {
			t.Errorf("delete: %v", err)
		}
	}()
	if v, err := e.Get(ctx, id); err != nil || v["descr"] != "integration" || v["username"] != "root" {
		t.Errorf("stored: descr %v, username %v, %v", v["descr"], v["username"], err)
	}
	with := clientWith(t, func(cfg *opnsense.Config) { cfg.Key, cfg.Secret = once["key"], once["secret"] })
	if with.Instance().Core != c.Instance().Core {
		t.Error("the new key does not work")
	}
}

// TestCertificate: a certificate is issued by the add and not again by a change.
func TestCertificate(t *testing.T) {
	c, ctx := client(t), context.Background()
	e := entriesOf(t, c, "trust/cert#cert")
	id, err := e.Add(ctx, opnsense.Values{"action": "internal", "descr": "integration", "commonname": "integration.example.org",
		"key_type": "2048", "digest": "sha256", "lifetime": int64(30), "cert_type": "server_cert", "country": "NL",
		"state": "ZH", "city": "Delft", "organization": "example", "email": "root@example.org", "private_key_location": "firewall"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Delete(ctx, id)
	first, err := e.Get(ctx, id)
	if err != nil || first["crt"] == "" {
		t.Fatalf("no certificate issued: %v", err)
	}
	if err := e.Set(ctx, id, opnsense.Values{"descr": "integration2"}); err != nil {
		t.Fatal(err)
	}
	second, err := e.Get(ctx, id)
	if err != nil || second["crt"] != first["crt"] || second["prv"] != first["prv"] || second["descr"] != "integration2" {
		t.Errorf("a change of the description changed the certificate: same certificate %v, same key %v, %v", second["crt"] == first["crt"], second["prv"] == first["prv"], err)
	}
}

// TestServerExportPresets: the export presets of an OpenVPN server, an entry of
// one object for the whole list, whose empty values read as null.
func TestServerExportPresets(t *testing.T) {
	c, ctx := client(t), context.Background()
	servers := entriesOf(t, c, "openvpn/instances#Instances.Instance")
	e := entriesOf(t, c, "openvpn/export#servers.server")
	server, err := servers.Add(ctx, opnsense.Values{"role": "server", "description": "export", "server": "192.0.2.0/24",
		"dev_type": "tun", "proto": "udp", "verify_client_cert": "none", "authmode": []string{"Local Database"}, "topology": "subnet", "enabled": true})
	if err != nil {
		t.Fatal(err)
	}
	defer servers.Delete(ctx, server)
	ids, err := e.List(ctx)
	if err != nil || len(ids) == 0 {
		t.Fatalf("no server is listed: %v", err)
	}
	if err := e.Set(ctx, ids[0], opnsense.Values{"hostname": "vpn.example.org", "local_port": nil, "validate_server_cn": false}); err != nil {
		t.Fatal(err)
	}
	if v, err := e.Get(ctx, ids[0]); err != nil || !slices.Equal(v["hostname"].([]string), []string{"vpn.example.org"}) {
		t.Errorf("stored %v: %v", v, err)
	}
	if err := e.Set(ctx, "9999", opnsense.Values{"hostname": "lost.example.org"}); !errors.Is(err, opnsense.ErrNotFound) {
		t.Errorf("a server that does not exist: %v", err)
	}
}

// TestPortalTemplate: one endpoint for add and update, the uuid in the body, and an
// add with a name that exists is refused instead of overwriting the entry.
func TestPortalTemplate(t *testing.T) {
	c, ctx := client(t), context.Background()
	id := "captiveportal/template#templates.template"
	e, err := c.Entries(id)
	if err == nil && !e.Info().Addable || err != nil {
		id = "captiveportal/service#templates.template" // up to 26.1
		e = entriesOf(t, c, id)
	}
	if !e.Info().Addable {
		t.Skipf("%s: the data of this release describes no add", id)
	}
	var file bytes.Buffer
	z := zip.NewWriter(&file)
	if w, err := z.Create("index.html"); err != nil {
		t.Fatal(err)
	} else if _, err := w.Write([]byte("<html>integration</html>")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	content := base64.StdEncoding.EncodeToString(file.Bytes())
	uid, err := e.Add(ctx, opnsense.Values{"name": "integration", "content": content})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Delete(ctx, uid)
	var exists *opnsense.ErrExists
	if _, err := e.Add(ctx, opnsense.Values{"name": "integration", "content": content}); !errors.As(err, &exists) || exists.ID != uid {
		t.Errorf("the same name again: %v", err)
	}
	if err := e.Set(ctx, uid, opnsense.Values{"name": "integration2"}); err != nil {
		t.Fatal(err)
	}
	if v, err := e.Get(ctx, uid); err != nil || v["name"] != "integration2" {
		t.Errorf("after the update: %v %v", v["name"], err)
	}
}

// TestServiceRuns: after Apply the service does what its switch says, whatever
// the activation answered (Monit on 25.7 and 26.1 starts at the second one).
func TestServiceRuns(t *testing.T) {
	c, ctx := client(t), context.Background()
	s, err := c.Settings("monit/settings")
	if err != nil {
		missing(t, err)
	}
	state := func() string {
		var v struct{ Status string }
		if err := c.Call(ctx, "GET", "/api/monit/service/status", nil, &v); err != nil {
			t.Fatal(err)
		}
		return v.Status
	}
	for _, on := range []bool{true, false, false} {
		if err := s.Set(ctx, opnsense.Values{"general.enabled": on}); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply(ctx); err != nil {
			t.Errorf("enabled %v: %v", on, err)
		}
		if got := state(); (got == "running") != on {
			t.Errorf("enabled %v: the status is %s", on, got)
		}
	}
}
