// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Claim (runtime references): OfferedOptions lists what the firewall
// offers for a field of a new entry (its empty-entry template), including
// options it fills in at runtime such as certificates, with their labels
// and without the empty choice; a field that is not a selection and a
// field the version lacks are errors, not an empty list.
func TestOfferedOptions(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	// the template's address as a selection the firewall fills at runtime
	// (shape as stunnel servercert on 26.7.10: refid -> certificate name)
	f.raw = map[string]string{"GET /api/quagga/ospfsettings/getNeighbor": `{"neighbor":{"enabled":"1","description":"",` +
		`"address":{"":{"value":"none","selected":1},"6a1f0c2b9d3e4":{"value":"Web GUI TLS certificate","selected":0},"5b2e":{"value":"other","selected":0}},` +
		`"pollinterval":"","priority":""}}`}
	c := mustConnect(t, f)
	n, _ := c.Entries(neighbors)
	got, err := n.OfferedOptions(ctx, "address")
	if err != nil {
		t.Fatal(err)
	}
	want := []Option{{Value: "5b2e", Label: "other"}, {Value: "6a1f0c2b9d3e4", Label: "Web GUI TLS certificate"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("offered %+v, want %+v", got, want)
	}
	if _, err := n.OfferedOptions(ctx, "description"); err == nil {
		t.Error("a text field offered options; want an error")
	}
	var na *ErrFieldNotAvailable
	if _, err := n.OfferedOptions(ctx, "nosuchfield"); !errors.As(err, &na) {
		t.Errorf("unknown field: %v, want ErrFieldNotAvailable", err)
	}
}

// Claim (ADR 0019 of the data): a field that accepts only the keys the
// firewall offers (an OSPF interface's interface) is checked against one
// read of what it offers: an interface that exists passes, one that does
// not is an *ErrInvalid naming the field, before anything is written;
// other fields' errors still come from Check.
func TestCheckOffered(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.raw = map[string]string{"GET /api/quagga/ospfsettings/getInterface": `{"interface":{"enabled":"1",` +
		`"interfacename":{"":{"value":"none","selected":1},"lan":{"value":"LAN","selected":0},"opt1":{"value":"DMZ","selected":0}}}}`}
	c := mustConnect(t, f)
	e, _ := c.Entries("quagga/ospfsettings#interfaces.interface")
	if fs := e.Info().Fields; !fs["interfacename"].OfferedOnly || fs["enabled"].OfferedOnly {
		t.Fatal("OfferedOnly: want it for interfacename only")
	}
	if err := e.CheckOffered(ctx, Values{"interfacename": "opt1", "enabled": true}); err != nil {
		t.Errorf("an offered interface: %v", err)
	}
	var inv *ErrInvalid
	err := e.CheckOffered(ctx, Values{"interfacename": "wan"})
	if !errors.As(err, &inv) || !strings.Contains(inv.Problems["interfacename"], "not offered by the firewall (it offers lan, opt1)") {
		t.Errorf("an interface the firewall lacks: %v", err)
	}
	err = e.CheckOffered(ctx, Values{"enabled": "yes", "interfacename": "wan"})
	if !errors.As(err, &inv) || inv.Problems["enabled"] == "" {
		t.Errorf("Check's errors kept: %v", err)
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "GET ") {
			t.Errorf("CheckOffered wrote: %s", call)
		}
	}
}
