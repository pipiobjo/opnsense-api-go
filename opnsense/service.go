// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"fmt"
	"time"

	"github.com/pipiobjo/opnsense-api-go/internal/transport"
	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// An activation's answer does not settle whether the service does what its
// switch says: "failed" can mean that there was nothing left to stop, and "ok"
// comes on 25.7 and 26.1 also when the start failed. So the switch and the status
// are read as well, where the data knows them (Action.Service).

// Service states as a status endpoint answers them.
const (
	serviceRunning = "running"
	serviceStopped = "stopped"
)

// action is the description of an activation in this firewall's version, nil
// when the data has none.
func (c *Client) action(path string) *capability.Action {
	for pkg, d := range c.data.Docs {
		res := c.inst.Resolved.Packages[pkg]
		if res == nil || res.Fragment == "" {
			continue
		}
		for _, a := range d.Actions[path] {
			if (capability.In{Hashes: a.In}).Has(res.Fragment) {
				return a
			}
		}
	}
	return nil
}

// activate calls one activation and judges it by its answer, the switch of the
// service and its status.
func (c *Client) activate(ctx context.Context, path string) error {
	a := c.action(path)
	var s *capability.Service
	if a != nil {
		s = a.Service
	}
	ok, answer, err := c.callActivation(ctx, path, a)
	if err != nil {
		return &ErrApply{Endpoint: path, Err: err}
	}
	if s == nil || c.cfg.ServiceWait < 0 {
		if !ok {
			return &ErrApply{Endpoint: path, Answer: answer}
		}
		return nil
	}
	on, known := c.switchedOn(ctx, s)
	if !ok {
		if state := c.serviceState(ctx, s); known && !on && state != serviceRunning && state != "" {
			return nil // switched off and not running: there was nothing left to stop
		}
		return &ErrApply{Endpoint: path, Answer: answer}
	}
	if !known || !on {
		return nil
	}
	if c.waitRunning(ctx, s) != serviceStopped {
		return nil // running, or a status that does not tell
	}
	// Monit on 25.7 and 26.1 starts at the second activation only
	if ok, answer, err = c.callActivation(ctx, path, a); err != nil {
		return &ErrApply{Endpoint: path, Err: err}
	}
	if !ok {
		return &ErrApply{Endpoint: path, Answer: answer}
	}
	if c.waitRunning(ctx, s) != serviceStopped {
		return nil
	}
	return &ErrNotRunning{Endpoint: path, Status: s.Status}
}

// callActivation sends the request; ok: the answer says that it did its work.
func (c *Client) callActivation(ctx context.Context, path string, a *capability.Action) (ok bool, answer string, err error) {
	var resp map[string]any
	if err := c.t.Post(ctx, path, nil, &resp, c.cfg.ApplyTimeout); err != nil {
		return false, "", err
	}
	if a != nil && a.Done != nil {
		ok = a.Done.Judge(resp)
	} else {
		ok = applyOK(resp)
	}
	return ok, transport.Trunc([]byte(fmt.Sprint(resp))), nil
}

// switchedOn reads the switch of a service; known is false when the data names
// none or it cannot be read (a key without the privilege).
func (c *Client) switchedOn(ctx context.Context, s *capability.Service) (on, known bool) {
	var resp map[string]any
	switch {
	case s.Switched != "":
		if c.t.Get(ctx, s.Switched, nil, &resp) != nil {
			return false, false
		}
		on, known = resp["enabled"].(bool)
	case s.Get != "":
		if c.t.Get(ctx, s.Get, nil, &resp) != nil {
			return false, false
		}
		v, _ := lookup(resp, s.Wrapper+"."+s.Enabled)
		text, isText := v.(string)
		on, known = text == "1", isText
	}
	return on, known
}

// serviceState reads the status, "" when it cannot be read.
func (c *Client) serviceState(ctx context.Context, s *capability.Service) string {
	var resp map[string]any
	if c.t.Get(ctx, s.Status, nil, &resp) != nil {
		return ""
	}
	state, _ := resp["status"].(string)
	return state
}

// waitRunning reads the status until the service runs, for at most
// Config.ServiceWait: a daemon can take a moment after its start script ended.
func (c *Client) waitRunning(ctx context.Context, s *capability.Service) string {
	end := time.Now().Add(c.cfg.ServiceWait)
	for {
		state := c.serviceState(ctx, s)
		if state != serviceStopped || !time.Now().Before(end) {
			return state
		}
		select {
		case <-ctx.Done():
			return state
		case <-time.After(min(time.Second, c.cfg.ServiceWait/10+time.Millisecond)):
		}
	}
}
