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
// the further actions of its resource (Info.ApplyMore) after it, then the
// activations of other services marked "+" (run only when their conditions
// hold), separated by spaces.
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
	done := map[string]bool{} // an endpoint two activations share runs once
	for _, p := range c.Pending() {
		if err := c.applyEndpoint(ctx, p, false, done); err != nil {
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

// activation of a bound resource: its apply endpoint and further actions,
// then the activations of other services of every resource that shares
// them (othersOf), marked "+".
func (b *bound) activation() string {
	base := activation(b.api)
	if base == "" {
		return ""
	}
	for _, o := range b.c.othersOf(base) {
		base += " " + otherMark + o.Path
	}
	return base
}

// applyEndpoint runs one activation (activation): if it is pending, or
// always with force; its endpoints in order, stopping at the first that
// fails; an activation of another service only when its conditions hold.
// An endpoint in done (nil: none) already ran in this Apply and is skipped;
// the ones that run are added. A mutation that is saved while the call runs keeps it pending:
// the generation is compared, not just cleared.
func (c *Client) applyEndpoint(ctx context.Context, p string, force bool, done map[string]bool) error {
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
		ep, other := strings.CutPrefix(ep, otherMark)
		if done[ep] {
			continue
		}
		if other {
			if ok, err := c.holds(ctx, ep); err != nil {
				return errors.Join(idle, &ErrApply{Endpoint: ep, Err: err})
			} else if !ok {
				continue
			}
		}
		err := c.activate(ctx, ep)
		var stopped *ErrNotRunning
		if errors.As(err, &stopped) {
			idle = errors.Join(idle, err)
		} else if err != nil {
			return errors.Join(idle, err)
		}
		if done != nil {
			done[ep] = true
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
		applyErr = c.applyEndpoint(ctx, apply, false, nil)
	}
	return errors.Join(readBack, applyErr)
}
