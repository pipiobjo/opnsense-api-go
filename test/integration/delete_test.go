// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense"
)

// TestDeleteRefusedCore: the core refuses to delete a Kea subnet a
// reservation refers to (delBase, as for every list without its own
// deletion), so Delete reports ErrDeleteRefused naming the reservation,
// the subnet stays and nothing is pending; once the reservation is gone
// the subnet is deleted.
// That is what the data says (the reservation's subnet: OnDelete refused).
// The data of a frozen series built before the effect of a delete was
// derived (25.7, generator 0.40) says nothing; then the client reports
// what the firewall did: no error and the subnet gone (25.7 deletes it), or
// a refusal and the subnet still there.
func TestDeleteRefusedCore(t *testing.T) {
	c := client(t)
	ctx := context.Background()
	subnets, err := c.Entries("kea/dhcpv4#subnets.subnet4")
	if err != nil {
		t.Fatal(err)
	}
	reservations, err := c.Entries("kea/dhcpv4#reservations.reservation")
	if err != nil {
		t.Fatal(err)
	}
	s, err := subnets.Add(ctx, opnsense.Values{"subnet": "192.0.2.0/24", "description": "refused subnet"})
	if err != nil {
		t.Fatal(err)
	}
	defer subnets.Delete(ctx, s)
	r, err := reservations.Add(ctx, opnsense.Values{"subnet": s, "ip_address": "192.0.2.10", "hw_address": "02:00:00:00:00:01", "description": "refers to the subnet"})
	if err != nil {
		t.Fatal(err)
	}
	defer reservations.Delete(ctx, r)
	before := len(c.Pending())
	err = subnets.Delete(ctx, s)
	var refused *opnsense.ErrDeleteRefused
	if !refusesDelete(reservations.Info(), "subnet") {
		_, gerr := subnets.Get(ctx, s)
		switch {
		case err == nil && !errors.Is(gerr, opnsense.ErrNotFound):
			t.Errorf("the data says nothing about the deletion; Delete reported success, but the subnet reads back: %v", gerr)
		case errors.As(err, &refused) && gerr != nil:
			t.Errorf("the data says nothing about the deletion; Delete reported a refusal, but the subnet is gone: %v", gerr)
		case err != nil && !errors.As(err, &refused):
			t.Errorf("the data says nothing about the deletion; Delete: %v", err)
		}
		t.Logf("the data says nothing about deleting a subnet in use; the firewall answered %v", err)
		return
	}
	if !errors.As(err, &refused) || errors.Is(err, opnsense.ErrOutcomeUnknown) {
		t.Fatalf("delete of a subnet in use: %v, want ErrDeleteRefused", err)
	}
	if !strings.Contains(refused.Title, "in use by") || !strings.Contains(refused.Message, "refers to the subnet") || !strings.Contains(refused.Message, r) {
		t.Errorf("the refusal does not name the reservation: %q %q", refused.Title, refused.Message)
	}
	if _, err := subnets.Get(ctx, s); err != nil {
		t.Errorf("the subnet is gone: %v", err)
	}
	if n := len(c.Pending()); n != before {
		t.Errorf("pending %d after the refusal, %d before", n, before)
	}
	if err := reservations.Delete(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := subnets.Delete(ctx, s); err != nil {
		t.Errorf("delete once the reservation is gone: %v", err)
	}
}

// refusesDelete: the data says that the firewall refuses to delete an
// entry while field of an entry of in names it.
func refusesDelete(in opnsense.Info, field string) bool {
	for _, r := range in.Fields[field].Relations {
		if r.OnDelete == opnsense.OnDeleteRefused {
			return true
		}
	}
	return false
}
