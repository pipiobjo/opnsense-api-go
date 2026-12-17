// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// Pending lists the activations Apply would run: an apply endpoint, with
// the further actions of its resource (Info.ApplyMore) after it, separated
// by spaces.
func (c *Client) Pending() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.pending))
	for p := range c.pending {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Apply activates saved changes: every pending apply endpoint is called
// once. Writes alone change only the stored configuration.
//
// The pending list lives only in this Client: a new process (the next
// provider run after a failed apply) starts with none. Entries.Apply and
// Settings.Apply call their endpoint unconditionally for that reason.
func (c *Client) Apply(ctx context.Context) error {
	if c.cfg.ReadOnly {
		return &ErrReadOnly{Resource: "apply", Reason: readOnlyModeReason, Mode: true}
	}
	var errs []error
	for _, p := range c.Pending() {
		if err := c.applyEndpoint(ctx, p, false); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// activation: the endpoints that activate saved changes of a resource, in
// order (API.Apply, then API.ApplyMore), joined by spaces: the unit that
// Apply, the pending list and AutoApply work on; "" without an apply
// endpoint. Resources with the same apply endpoint but other further
// actions are separate activations.
func activation(a *capability.API) string {
	if a == nil || a.Apply == "" {
		return ""
	}
	return strings.Join(append([]string{a.Apply}, a.ApplyMore...), " ")
}

func (b *bound) activation() string { return activation(b.api) }

// applyEndpoint runs one activation (activation): if it is pending, or
// always with force; its endpoints in order, stopping at the first that
// fails. A mutation that is saved while the call runs keeps it pending:
// the generation is compared, not just cleared.
func (c *Client) applyEndpoint(ctx context.Context, p string, force bool) error {
	if c.cfg.ReadOnly {
		return &ErrReadOnly{Resource: p, Reason: readOnlyModeReason, Mode: true}
	}
	if p == "" {
		return nil // the resource has no apply endpoint: saved is active
	}
	unlock, err := c.lock(ctx, "apply:"+p)
	if err != nil {
		return &ErrApply{Endpoint: p, Err: err}
	}
	defer unlock()
	c.mu.Lock()
	gen, ok := c.pending[p]
	c.mu.Unlock()
	if !ok && !force {
		return nil
	}
	var idle error // the activation was done, the service does not run
	for _, ep := range strings.Fields(p) {
		err := c.activate(ctx, ep)
		var stopped *ErrNotRunning
		if errors.As(err, &stopped) {
			idle = errors.Join(idle, err)
		} else if err != nil {
			return errors.Join(idle, err)
		}
	}
	c.mu.Lock()
	if cur, ok := c.pending[p]; ok && cur == gen {
		delete(c.pending, p)
	}
	c.mu.Unlock()
	return idle
}

// applyOK: {"status": "ok"} from most service controllers, {"result":
// "ok"} from some (openvpn on 26.7.9), {"response": "OK\n\n"} from actions
// that pass on the output of a configd script (os-bind's service/dnsbl;
// configd answers "Execute error" when the script fails). Anything else is
// not success.
func applyOK(resp map[string]any) bool {
	for _, k := range []string{"status", "result", "response"} {
		if v, _ := resp[k].(string); strings.EqualFold(strings.TrimSpace(v), "ok") {
			return true
		}
	}
	return false
}

// finish completes a mutation that reached the firewall: the apply
// endpoint is already pending (markPending right after the request); the
// read-back result comes first, then AutoApply. Both errors are returned,
// so a failing apply cannot hide a value the firewall did not keep.
func (c *Client) finish(ctx context.Context, apply string, readBack error) error {
	var applyErr error
	if c.cfg.AutoApply && apply != "" {
		applyErr = c.applyEndpoint(ctx, apply, false)
	}
	return errors.Join(readBack, applyErr)
}
