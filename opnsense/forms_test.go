// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
	"github.com/pipiobjo/opnsense-api-go/opnsense/opnsensetest"
)

// Claim: the client follows every form of request, answer and activation the
// data describes, where the firewall would otherwise lose a value, change
// something else, or store nothing, and answer "saved". The data is that of real
// releases (testdata/forms); the fake does what the firewall does when a request
// does not follow it.

const (
	peers     = "wireguard/client#clients.client"
	instances = "wireguard/server#servers.server"
	certs     = "trust/cert#cert"
	rulesets  = "ids/settings#files.file"
	ruleProps = "ids/settings#fileTags.tag"
	exports   = "openvpn/export#servers.server"
	templates = "captiveportal/template#templates.template"
	apiKeys   = "auth/user_api_key#apikey"

	zip, zip2 = "UEsDBAoAAAAAAAAAAAAAAA==", "UEsDBAoAAAAAAAAAAAAAAB=="
)

func formsData(t *testing.T) *capability.Set {
	t.Helper()
	s, err := capability.Load(os.DirFS("capability/testdata/forms"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// forms connects to a fake with the special resources of the newest release.
func forms(t *testing.T, fake opnsensetest.Config, mod ...func(*Config)) (*opnsensetest.Firewall, *Client) {
	t.Helper()
	if fake.Data == nil {
		fake.Data = formsData(t)
	}
	f := opnsensetest.New(t, fake)
	cfg := Config{URL: f.URL(), Key: opnsensetest.Key, Secret: opnsensetest.Secret, TLS: TLS{PinSHA256: f.Pin()},
		Capabilities: fake.Data, ServiceWait: 5 * time.Millisecond}
	for _, m := range mod {
		m(&cfg)
	}
	c, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func entries(t *testing.T, c *Client, id string) *Entries {
	t.Helper()
	e, err := c.Entries(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func settings(t *testing.T, c *Client, id string) *Settings {
	t.Helper()
	s, err := c.Settings(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// lastPost is the last POST to a path with this prefix.
func lastPost(t *testing.T, f *opnsensetest.Firewall, prefix string) opnsensetest.Request {
	t.Helper()
	for _, r := range slices.Backward(f.Requests()) {
		if r.Method == "POST" && strings.HasPrefix(r.Path, prefix) {
			return r
		}
	}
	t.Fatalf("no POST to %s", prefix)
	return opnsensetest.Request{}
}

// TestNeedsGoWithEveryChange: a WireGuard peer keeps its instances when another
// field changes (Operation.Needs).
func TestNeedsGoWithEveryChange(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	f.Seed(instances, "inst-1", map[string]string{"name": "wg0"})
	f.Seed(instances, "inst-2", map[string]string{"name": "wg1"})
	f.Seed(peers, "peer-1", map[string]string{"name": "a", "servers": "inst-1", "enabled": "1"})
	e := entries(t, c, peers)
	if err := e.Set(ctx, "peer-1", Values{"name": "b"}); err != nil {
		t.Fatal(err)
	}
	if got := f.Entries(peers)["peer-1"]; got["servers"] != "inst-1" || got["name"] != "b" {
		t.Errorf("after a change of the name: %v", got)
	}
	if err := e.Set(ctx, "peer-1", Values{"servers": []string{"inst-2"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.Entries(peers)["peer-1"]["servers"]; got != "inst-2" {
		t.Errorf("a given value must win over the stored one: %q", got)
	}
}

// TestNeededValueNotShown: what must go with a change and is not shown is asked
// for, not left out.
func TestNeededValueNotShown(t *testing.T) {
	d := formsData(t)
	for _, v := range d.Docs[capability.CorePackage].Resources[peers].Fields["servers"] {
		v.WriteOnly = true
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	f.Seed(peers, "peer-1", map[string]string{"name": "a"})
	err := entries(t, c, peers).Set(context.Background(), "peer-1", Values{"name": "b"})
	var bad *ErrInvalid
	if !errors.As(err, &bad) || bad.Problems["servers"] == "" || f.Entries(peers)["peer-1"]["name"] != "a" {
		t.Errorf("got %v", err)
	}
}

// TestCertificateInputs: the data a certificate is issued with is sent with the
// add and not compared (Field.Input); a change says that nothing is issued again
// unless the caller asks for it (Operation.Sends).
func TestCertificateInputs(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	e := entries(t, c, certs)
	id, err := e.Add(ctx, Values{"descr": "web", "action": "internal", "commonname": "web.example.org", "lifetime": 90})
	if err != nil {
		t.Fatal(err)
	}
	cert := lastPost(t, f, "/api/trust/cert/add").Body["cert"].(map[string]any)
	if cert["commonname"] != "web.example.org" || cert["action"] != "internal" {
		t.Errorf("sent %v", cert)
	}
	var bad *ErrInvalid
	if _, err := e.Add(ctx, Values{"descr": "x", "valid_to": "1"}); !errors.As(err, &bad) || bad.Problems["valid_to"] == "" {
		t.Errorf("a value the firewall works out: %v", err)
	}
	in := e.Info().Fields
	if !in["commonname"].Input || in["valid_to"].Input || !in["csr"].MayChange {
		t.Errorf("commonname %+v, valid_to %+v, csr %+v", in["commonname"], in["valid_to"], in["csr"])
	}
	for _, tc := range []struct {
		give Values
		want string
	}{{Values{"descr": "web2"}, "manual"}, {Values{"descr": "web3", "action": "reissue"}, "reissue"}} {
		if err := e.Set(ctx, id, tc.give); err != nil {
			t.Fatal(err)
		}
		if got := lastPost(t, f, "/api/trust/cert/set").Body["cert"].(map[string]any)["action"]; got != tc.want {
			t.Errorf("%v: action %v, want %s", tc.give, got, tc.want)
		}
	}
}

// TestValueMayChange: a field the firewall may fill itself is not reported when
// it reads back as something else (Operation.MayCompute); any other one is.
func TestValueMayChange(t *testing.T) {
	_, c := forms(t, opnsensetest.Config{Normalize: func(_, field, s string) string {
		if field == "csr" || field == "descr" && s == "odd" {
			return "other"
		}
		return s
	}})
	e := entries(t, c, certs)
	if _, err := e.Add(context.Background(), Values{"descr": "web", "csr": "mine"}); err != nil {
		t.Errorf("csr: %v", err)
	}
	var diff *ErrNotApplied
	if _, err := e.Add(context.Background(), Values{"descr": "odd"}); !errors.As(err, &diff) {
		t.Errorf("descr: %v", err)
	}
}

// TestFixedEntries: rulesets are named by their file name: it goes into the path,
// percent-encoded, the object is the whole body, and nothing is added or deleted.
func TestFixedEntries(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	e := entries(t, c, rulesets)
	for _, id := range []string{"emerging-dns.rules", "my own.rules"} {
		f.Seed(rulesets, id, map[string]string{"enabled": "0"})
		if err := e.Set(ctx, id, Values{"enabled": true}); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got := f.Entries(rulesets)[id]["enabled"]; got != "1" {
			t.Errorf("%s: enabled %q", id, got)
		}
		req := lastPost(t, f, "/api/ids/settings/setRuleset")
		if req.Path != "/api/ids/settings/setRuleset/"+id || !maps.Equal(req.Body, map[string]any{"enabled": "1"}) {
			t.Errorf("request %+v", req)
		}
	}
	if err := e.Set(ctx, "none.rules", Values{"enabled": true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an entry the firewall does not have: %v", err)
	}
	for _, id := range []string{"a/b", "..", "", "a\nb", `a\b`} {
		if err := e.Set(ctx, id, Values{"enabled": true}); !errors.Is(err, ErrBadID) {
			t.Errorf("%q: %v", id, err)
		}
	}
	var bad *ErrInvalid
	if err := e.Set(ctx, "my own.rules", Values{"filename": "x"}); !errors.As(err, &bad) {
		t.Errorf("the key itself: %v", err)
	}
	var none *ErrNoOperation
	if _, err := e.Add(ctx, Values{"enabled": true}); !errors.As(err, &none) {
		t.Errorf("add: %v", err)
	}
	if err := e.Delete(ctx, "my own.rules"); !errors.As(err, &none) {
		t.Errorf("delete: %v", err)
	}
	if in := e.Info(); in.Addable || !in.Updatable || !in.Fields["filename"].Fixed || in.Fields["enabled"].Fixed {
		t.Errorf("info: addable %v, updatable %v, %+v", in.Addable, in.Updatable, in.Fields)
	}
	ids, err := e.List(ctx)
	if err != nil || !slices.Equal(ids, []string{"emerging-dns.rules", "my own.rules"}) {
		t.Errorf("list: %v %v", ids, err)
	}
}

// TestListReadAsOneObject: properties of the rulesets (Operation.Map and
// MapField) are read and written by key; a key the firewall does not have is
// refused, because it would answer "saved".
func TestListReadAsOneObject(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	e := entries(t, c, ruleProps)
	if rows, err := e.Rows(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("an empty list, which PHP writes as []: %v %v", rows, err)
	}
	f.Seed(ruleProps, "abuse_ch.token", nil)
	f.Seed(ruleProps, "et.token", map[string]string{"value": "old"})
	if err := e.Set(ctx, "abuse_ch.token", Values{"value": "abc"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"abuse_ch.token": "abc"}
	if got := lastPost(t, f, "/api/ids/settings/setRulesetproperties").Body["properties"]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("sent %v", got)
	}
	if v, err := e.Get(ctx, "et.token"); err != nil || v["value"] != "old" || v["property"] != "et.token" {
		t.Errorf("the other one: %v %v", v, err)
	}
	if err := e.Set(ctx, "none", Values{"value": "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown key: %v", err)
	}
}

// TestExportPresets: one object with an entry per server (Operation.Map without
// MapField), and empty values that read as null (gap empty-not-shown).
func TestExportPresets(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	f.Seed(exports, "1", map[string]string{"hostname": "vpn.example.org", "local_port": "1194"})
	e := entries(t, c, exports)
	if err := e.Set(ctx, "1", Values{"hostname": "vpn2.example.org", "local_port": nil, "cryptoapi": false}); err != nil {
		t.Fatal(err)
	}
	req := lastPost(t, f, "/api/openvpn/export/storePresets")
	if req.Path != "/api/openvpn/export/storePresets/1" || f.Entries(exports)["1"]["hostname"] != "vpn2.example.org" {
		t.Errorf("%+v", req)
	}
	if err := e.Set(ctx, "2", Values{"hostname": "x.example.org"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a server that is not listed would answer ok: %v", err)
	}
}

// TestTemplates: one endpoint for add and update, the uuid in the body
// (Operation.IDField), no get; and an add that would overwrite another entry is
// refused (Operation.Replaces).
func TestTemplates(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	e := entries(t, c, templates)
	id, err := e.Add(ctx, Values{"name": "guests", "content": zip})
	if err != nil {
		t.Fatal(err)
	}
	if body := lastPost(t, f, "/api/captiveportal/template/saveTemplate").Body; body["name"] != "guests" || body["uuid"] != nil {
		t.Errorf("add sent %v", body)
	}
	var exists *ErrExists
	if _, err := e.Add(ctx, Values{"name": "guests", "content": zip2}); !errors.As(err, &exists) || exists.ID != id {
		t.Errorf("the same name again: %v", err)
	}
	if err := e.Set(ctx, id, Values{"content": zip2}); err != nil {
		t.Fatal(err)
	}
	if body := lastPost(t, f, "/api/captiveportal/template/saveTemplate").Body; body["uuid"] != id || body["name"] != "guests" {
		t.Errorf("set sent %v", body)
	}
	var bad *ErrInvalid
	if err := e.Set(ctx, id, Values{"content": ""}); !errors.As(err, &bad) {
		t.Errorf("a value that cannot be cleared: %v", err)
	}
	if n := len(f.Entries(templates)); n != 1 {
		t.Errorf("%d entries", n)
	}
}

// TestIssuedKey: the secret of an API key reaches the caller although the
// description is given in a second step, and the id, made from the key, is in no
// log and no error text.
func TestIssuedKey(t *testing.T) {
	var log bytes.Buffer
	fail := false
	f, c := forms(t, opnsensetest.Config{Refuse: func(_, p string) bool { return fail && strings.Contains(p, "/user_api_key/set") }},
		func(cfg *Config) {
			cfg.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		})
	ctx := context.Background()
	e := entries(t, c, apiKeys)
	v := Values{"username": "robot", "descr": "for the robot"}
	var once *ErrIssued
	if _, err := e.Add(ctx, v); !errors.As(err, &once) || len(f.Entries(apiKeys)) != 0 {
		t.Fatalf("Add would lose the secret: %v", err)
	}
	if err := e.Check(v); err != nil {
		t.Errorf("check: %v", err)
	}
	id, values, err := e.AddIssued(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Entries(apiKeys)[id]; values["secret"] == "" || values["key"] != got["key"] || got["descr"] != "for the robot" || got["username"] != "robot" {
		t.Errorf("returned %v, stored %v", values, got)
	}
	var bad *ErrInvalid
	if err := e.Set(ctx, id, Values{"username": "x"}); !errors.As(err, &bad) {
		t.Errorf("the owner cannot change: %v", err)
	}
	if _, _, err := e.AddIssued(ctx, Values{"username": "a/b"}); !errors.As(err, &bad) {
		t.Errorf("a slash in the path: %v", err)
	}
	fields := e.Info().Fields
	if !fields["username"].AddOnly || fields["username"].Overwritten || fields["descr"].Overwritten || !fields["key"].Overwritten || !slices.Equal(e.Info().Once, []string{"secret"}) {
		t.Errorf("info %+v", fields)
	}
	fail = true
	id2, values, err := e.AddIssued(ctx, v)
	if err == nil || id2 == "" || values["secret"] == "" {
		t.Errorf("the key exists, so its secret must be returned: %q %v %v", id2, values, err)
	}
	err = errors.Join(err, e.Set(ctx, id, Values{"descr": "x"}), e.Set(ctx, id+"x", Values{"descr": "x"}))
	if err := e.Delete(ctx, id); err != nil {
		t.Error(err)
	}
	f2, c2 := forms(t, opnsensetest.Config{Drop: func(_, field string) bool { return field == "descr" }})
	id3, _, lost := entries(t, c2, apiKeys).AddIssued(ctx, v)
	var diff *ErrNotApplied
	if !errors.As(lost, &diff) || f2.Entries(apiKeys)[id3] == nil {
		t.Errorf("a description that was not stored: %q %v", id3, lost)
	}
	err = errors.Join(err, lost)
	for _, secret := range []string{id, id2, id3, values["secret"], values["key"]} {
		if strings.Contains(log.String()+err.Error(), strings.TrimRight(secret, "=")) {
			t.Errorf("%q is in the log or an error text", secret)
		}
	}
}

// TestNotStored: the form of a tool is no setting.
func TestNotStored(t *testing.T) {
	_, c := forms(t, opnsensetest.Config{})
	s := settings(t, c, "auth/priv")
	var not *ErrNotStored
	if err := s.Set(context.Background(), Values{}); !errors.As(err, &not) {
		t.Errorf("set: %v", err)
	}
	if !s.Info().NotStored || slices.ContainsFunc(c.Resources(), func(in Info) bool { return in.ID == "auth/priv" }) {
		t.Error("offered as a setting")
	}
	all, err := Schemas(c.Data())
	if err != nil || slices.ContainsFunc(all, func(s Schema) bool { return s.ID == "auth/priv" }) {
		t.Errorf("in Schemas: %v", err)
	}
}

// TestOuterAndSection: an object below two keys in requests as in answers, and an
// endpoint that takes one section only.
func TestOuterAndSection(t *testing.T) {
	d := formsData(t)
	core := d.Docs[capability.CorePackage].Resources
	for _, a := range core[peers].API {
		for _, op := range []string{"get", "add", "set"} {
			a.Operations[op].Outer = "node"
		}
	}
	for _, a := range core["monit/settings"].API {
		a.Operations["set"].Section = "general"
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	e := entries(t, c, peers)
	id, err := e.Add(context.Background(), Values{"name": "a", "pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "tunneladdress": []string{"192.0.2.7/32"}})
	if err == nil {
		err = e.Set(context.Background(), id, Values{"name": "b"})
	}
	if err != nil || f.Entries(peers)[id]["name"] != "b" {
		t.Errorf("below two keys: %v", err)
	}
	m := settings(t, c, "monit/settings")
	if err := m.Check(Values{"general.enabled": true}); err != nil {
		t.Errorf("in the section: %v", err)
	}
	s := settings(t, c, "ids/settings")
	for _, a := range core["ids/settings"].API {
		a.Operations["set"].Section = "elsewhere"
	}
	var bad *ErrInvalid
	if err := s.Check(Values{"general.enabled": true}); !errors.As(err, &bad) {
		t.Errorf("outside the section: %v", err)
	}
}

// TestServiceFollowsItsSwitch: what an activation's answer does not say.
func TestServiceFollowsItsSwitch(t *testing.T) {
	const monit = "/api/monit/service/reconfigure"
	for _, tc := range []struct {
		name   string
		on     bool
		starts int // the activation that starts it; 0: none
		fails  bool
		wait   time.Duration
		calls  int
		want   any
	}{
		{"runs", true, 1, false, time.Millisecond, 1, nil},
		{"ok, and it starts at the second activation only", true, 2, false, time.Millisecond, 2, nil},
		{"ok, and it never runs", true, 0, false, time.Millisecond, 2, new(*ErrNotRunning)},
		{"the caller asks for the answer alone", true, 0, false, -1, 1, nil},
		{"failed with the switch off: nothing was left to stop", false, 1, true, time.Millisecond, 0, nil},
		{"failed with the switch on", true, 1, true, time.Millisecond, 0, new(*ErrApply)},
		{"off and ok", false, 1, false, time.Millisecond, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := forms(t, opnsensetest.Config{
				Starts:    func(_ string, n int) bool { return tc.starts != 0 && n >= tc.starts },
				FailApply: func(string) bool { return tc.fails },
			}, func(cfg *Config) { cfg.ServiceWait = tc.wait })
			s := settings(t, c, "monit/settings")
			if err := s.Set(context.Background(), Values{"general.enabled": tc.on}); err != nil {
				t.Fatal(err)
			}
			err := c.Apply(context.Background())
			if tc.want == nil && err != nil || tc.want != nil && !errors.As(err, tc.want) {
				t.Errorf("got %v", err)
			}
			if n := f.Applied(monit); n != tc.calls {
				t.Errorf("%d activations, want %d", n, tc.calls)
			}
			if left := len(c.Pending()); left != map[bool]int{true: 1, false: 0}[tc.fails && tc.on] {
				t.Errorf("%d pending", left)
			}
		})
	}
}

// TestServiceSwitchedElsewhere: IPsec has no settings field for its switch.
func TestServiceSwitchedElsewhere(t *testing.T) {
	_, c := forms(t, opnsensetest.Config{Starts: func(string, int) bool { return false }})
	e := entries(t, c, "ipsec/connections#Connections.Connection")
	ctx := context.Background()
	if err := e.Apply(ctx); err != nil {
		t.Errorf("switched off: %v", err)
	}
	if err := c.Call(ctx, "POST", "/api/ipsec/connections/toggle/1", nil, nil); err != nil {
		t.Fatal(err)
	}
	var idle *ErrNotRunning
	if err := e.Apply(ctx); !errors.As(err, &idle) {
		t.Errorf("switched on and stopped: %v", err)
	}
}

// TestActivationWithItsOwnAnswer: "no change" is a success where the data says
// so, and "ok" is none there.
func TestActivationWithItsOwnAnswer(t *testing.T) {
	d := formsData(t)
	for _, a := range d.Docs[capability.CorePackage].Actions["/api/ids/service/updateRules"] {
		a.Done = &capability.Done{Key: "result", Values: []string{"no change", "new"}}
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	if err := entries(t, c, rulesets).Apply(context.Background()); err != nil || f.Applied("/api/ids/service/updateRules") != 1 {
		t.Errorf("no change: %v", err)
	}
	for _, a := range d.Docs[capability.CorePackage].Actions["/api/ids/service/updateRules"] {
		if a.Done.Judge(map[string]any{"result": "ok"}) {
			t.Error("a value that is not listed counts as success")
		}
	}
}

// TestWhatAConsumerMustKnow: the data's doubts reach a consumer.
func TestWhatAConsumerMustKnow(t *testing.T) {
	_, c := forms(t, opnsensetest.Config{})
	tmpl := entries(t, c, templates).Info()
	if got := tmpl.Unconfirmed(Values{"name": "x", "content": zip}); len(got) != 1 || got["content"] == "" {
		t.Errorf("unconfirmed: %v", got)
	}
	if in := entries(t, c, peers).Info().Fields["servers"]; in.StoredIn == "" {
		t.Errorf("servers: %+v", in)
	}
	if in := entries(t, c, instances).Info().Fields["instance"]; !in.Numbered || in.Required || in.ServerSet {
		t.Errorf("instance: %+v", in)
	}
	if len(c.NotDescribed()) == 0 {
		t.Error("what the data does not describe is not named")
	}
}

// TestJoinedFields: the address of a virtual IP goes and comes as one value
// (Operation.Joins); a change of one part keeps the other, and a message about
// the value names a field the caller knows.
func TestJoinedFields(t *testing.T) {
	f, c := forms(t, opnsensetest.Config{})
	ctx := context.Background()
	const vips = "interfaces/vip_settings#vip"
	e := entries(t, c, vips)
	id, err := e.Add(ctx, Values{"interface": "lan", "mode": "ipalias", "subnet": "192.0.2.10", "subnet_bits": "24"})
	if err != nil {
		t.Fatal(err)
	}
	if body := lastPost(t, f, "/api/interfaces/vip_settings/addItem").Body["vip"].(map[string]any); body["network"] != "192.0.2.10/24" || body["subnet"] != nil {
		t.Errorf("sent %v", body)
	}
	for _, v := range []Values{{"descr": "x"}, {"subnet_bits": "25"}, {"subnet": "192.0.2.11"}} {
		if err := e.Set(ctx, id, v); err != nil {
			t.Fatalf("%v: %v", v, err)
		}
	}
	if got, err := e.Get(ctx, id); err != nil || got["subnet"] != "192.0.2.11" || got["subnet_bits"] != "25" || got["descr"] != "x" {
		t.Errorf("read %v: %v", got, err)
	}
	if got := e.b.named("set", "network"); got != "subnet" {
		t.Errorf("a message about network is said to be about %q", got)
	}
}

// TestFilledByTheFirewall: a required field the firewall fills is sent empty by an
// add without it: one that lacks it is refused (OpenVPN's vpnid).
func TestFilledByTheFirewall(t *testing.T) {
	d := formsData(t)
	for _, v := range d.Docs[capability.CorePackage].Resources[peers].Fields["keepalive"] {
		v.Required, v.EmptyFilled = true, true
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	_, err := entries(t, c, peers).Add(context.Background(), Values{"name": "a", "pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "tunneladdress": []string{"192.0.2.7/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if v, sent := lastPost(t, f, "/api/wireguard/client/addClient").Body["client"].(map[string]any)["keepalive"]; !sent || v != "" {
		t.Errorf("sent %v %v", v, sent)
	}
}

// TestRelationToFixedEntries: a relation to a list named by a key of the firewall
// takes the UUID of the stored entry, which that list does not show, so the list is
// not offered as the place to find it.
func TestRelationToFixedEntries(t *testing.T) {
	d := formsData(t)
	for id, n := range map[string]int{rulesets: 0, peers: 1} {
		r := d.Docs[capability.CorePackage].Resources[id]
		_, items, _ := strings.Cut(id, "#")
		if got := relatedResources(d)[relationKey(r.API[0].Model, items)]; len(got) != n {
			t.Errorf("%s: %v", id, got)
		}
	}
}

// TestSearchShowsNoObjects: a search row shows a list of objects as the ids they
// are stored under, so such a field is read from the entry itself.
func TestSearchShowsNoObjects(t *testing.T) {
	d := formsData(t)
	for _, v := range d.Docs[capability.CorePackage].Resources[peers].Fields["name"] {
		v.Rows = &capability.Rows{}
	}
	_, c := forms(t, opnsensetest.Config{Data: d})
	b := entries(t, c, peers).b
	if b.searchShows("name") || !b.searchShows("enabled") {
		t.Errorf("name %v, enabled %v", b.searchShows("name"), b.searchShows("enabled"))
	}
}

// TestRequires: what has to be true first is named before anything is sent, about
// settings and about the entry itself, and no settings are changed for it.
func TestRequires(t *testing.T) {
	d := formsData(t)
	for _, a := range d.Docs[capability.CorePackage].Resources[peers].API {
		a.Operations["del"].Requires = []capability.Condition{{Resource: "wireguard/general", Field: "enabled", Value: "1"}, {Field: "enabled", Value: "0"}}
		a.Operations["set"].Requires = []capability.Condition{{Resource: "ids/settings", Field: "general.homenet", Holds: "tunneladdress"}}
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	ctx := context.Background()
	f.Seed(peers, "peer-1", map[string]string{"name": "a", "enabled": "1", "tunneladdress": "192.0.2.7/32"})
	e, general := entries(t, c, peers), settings(t, c, "wireguard/general")
	refused := func(err error, in, field, want string) {
		t.Helper()
		var r *ErrRequires
		if !errors.As(err, &r) || r.In != in || r.Field != field || r.Want != want || !strings.Contains(err.Error(), field) {
			t.Errorf("got %v", err)
		}
	}
	refused(e.Delete(ctx, "peer-1"), "wireguard/general", "enabled", "1")
	if f.Entries(peers)["peer-1"] == nil || f.Settings("wireguard/general")["enabled"] == "1" {
		t.Error("something was changed")
	}
	if err := general.Set(ctx, Values{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	refused(e.Delete(ctx, "peer-1"), "", "enabled", "0")
	refused(e.Set(ctx, "peer-1", Values{"enabled": false}), "ids/settings", "general.homenet", "192.0.2.7/32")
	f.Change("ids/settings", "", "general.homenet", "198.51.100.0/24,192.0.2.7/32")
	if err := e.Set(ctx, "peer-1", Values{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	if err := e.Delete(ctx, "peer-1"); err != nil {
		t.Error(err)
	}
}

// TestNeededDefault: a field the firewall reads from the request goes into an add
// with its default; and a condition about another list looks for the entry.
func TestNeededDefault(t *testing.T) {
	d, keep := formsData(t), "25"
	r := d.Docs[capability.CorePackage].Resources[peers]
	for _, v := range r.Fields["keepalive"] {
		v.Default = &keep
	}
	for _, a := range r.API {
		a.Operations["add"].Needs = []string{"keepalive", "endpoint"}
		a.Operations["add"].Requires = []capability.Condition{{Resource: instances, Field: "name", Holds: "name"}}
	}
	f, c := forms(t, opnsensetest.Config{Data: d})
	e := entries(t, c, peers)
	v := Values{"name": "wg0", "pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "tunneladdress": []string{"192.0.2.7/32"}}
	var need *ErrRequires
	if _, err := e.Add(context.Background(), v); !errors.As(err, &need) || !strings.Contains(err.Error(), instances) {
		t.Fatalf("no such entry in the other list: %v", err)
	}
	f.Seed(instances, "inst-1", map[string]string{"name": "wg0"})
	if _, err := e.Add(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	sent := lastPost(t, f, "/api/wireguard/client/addClient").Body["client"].(map[string]any)
	if sent["keepalive"] != "25" || sent["endpoint"] != nil {
		t.Errorf("sent %v", sent)
	}
}

// TestFixedInSchemas: a field that names the entries of a list belonging to the
// firewall is Fixed in Schemas too, without a connection, so a consumer can
// build its schema from it; no other field is.
func TestFixedInSchemas(t *testing.T) {
	ss, err := Schemas(formsData(t))
	if err != nil {
		t.Fatal(err)
	}
	fixed := map[string][]string{}
	for _, s := range ss {
		for name, f := range s.Fields {
			if f.Fixed {
				fixed[s.ID] = append(fixed[s.ID], name)
			}
		}
	}
	if got := fixed[rulesets]; !slices.Equal(got, []string{"filename"}) {
		t.Errorf("%s: fixed %v, want [filename]", rulesets, got)
	}
	for id, names := range fixed {
		if id != rulesets && !strings.Contains(id, "#") {
			t.Errorf("%s: settings with a fixed field %v", id, names)
		}
	}
	if len(fixed) == 0 || fixed["unbound/settings#hosts.host"] != nil {
		t.Errorf("fixed fields %v", fixed)
	}
}

// TestMembersOfRows: a list of objects describes its members in FieldInfo,
// sorted, each as a field with its options and relations (os-nginx's SNI
// map: a host name and an upstream entry per object), so a consumer can
// model each object and fill a relation without reading the data; other
// fields have none.
func TestMembersOfRows(t *testing.T) {
	const upstreams = "nginx/settings#upstream"
	f := &capability.Field{Type: "TextField", ReadShape: "rows", Rows: &capability.Rows{Items: "item", Fields: map[string]*capability.Field{
		"upstream": {Type: "ModelRelationField", Required: true, Relations: []capability.Relation{{Source: "OPNsense.Nginx.Nginx", Items: "upstream"}}},
		"action":   {Type: "OptionField", Required: true, Options: []capability.Option{{Value: "deny"}, {Value: "allow"}}}}}}
	related := map[string][]string{relationKey("OPNsense.Nginx.Nginx", "upstream"): {upstreams}}
	fi := fieldInfo("data", f, nil, related)
	var names []string
	for _, m := range fi.Members {
		names = append(names, m.Name)
	}
	if fi.Kind != capability.KindRows || !slices.Equal(names, []string{"action", "upstream"}) {
		t.Fatalf("list of objects: kind %v, members %v", fi.Kind, names)
	}
	if a, u := fi.Members[0], fi.Members[1]; len(a.Options) != 2 || !a.Required ||
		len(u.Relations) != 1 || !slices.Equal(u.Relations[0].Resources, []string{upstreams}) {
		t.Errorf("members: %+v", fi.Members)
	}
	if fi := fieldInfo("description", &capability.Field{Type: "TextField"}, nil, nil); fi.Members != nil {
		t.Errorf("text field: members %v", fi.Members)
	}
}
