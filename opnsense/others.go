// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// otherMark: an endpoint of an activation that activates another service
// (capability.API.ApplyOthers) and runs only when its conditions hold.
const otherMark = "+"

// othersOf: the activations of other services of every resource on this
// firewall whose apply endpoint and further actions are base, by path.
// Resources that share an activation share these too: Kea's reservations
// and its settings have one activation, so it rebuilds what either feeds
// (Unbound's names, the filter's DHCP rules); the activation of a write
// cannot leave out what another resource's write of it needs.
func (c *Client) othersOf(base string) []*capability.ApplyOther {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.others[base]; ok {
		return v
	}
	var out []*capability.ApplyOther
	for _, id := range slices.Sorted(maps.Keys(c.owns)) {
		for _, pkg := range c.owns[id] {
			r := c.data.Docs[pkg].Resources[id]
			res := c.inst.Resolved.Packages[pkg]
			if res == nil || res.Fragment == "" || !r.Available(res.Fragment) {
				continue
			}
			a := r.APIFor(res.Fragment)
			if activation(a) != base {
				continue
			}
			for _, o := range a.ApplyOthers {
				if !slices.ContainsFunc(out, func(p *capability.ApplyOther) bool { return p.Path == o.Path }) {
					out = append(out, o)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b *capability.ApplyOther) int { return strings.Compare(a.Path, b.Path) })
	c.others[base] = out
	return out
}

// otherWhen: the conditions of an activation of another service, by path
// (the consumer's, the same for every resource that names it).
func (c *Client) otherWhen(path string) []*capability.When {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, list := range c.others {
		for _, o := range list {
			if o.Path == path {
				return o.When
			}
		}
	}
	return nil
}

// holds reports whether every condition of the activation of another
// service holds: the settings resource it names is read. A resource this
// firewall does not have (dnsmasq's on a version without it) collects
// nothing, so the activation is not needed.
func (c *Client) holds(ctx context.Context, path string) (bool, error) {
	read := map[string]map[string]string{}
	for _, w := range c.otherWhen(path) {
		vals, ok := read[w.Resource]
		if !ok {
			var err error
			if vals, err = c.settingsWire(ctx, w.Resource); err != nil {
				var na *ErrNotAvailable
				if errors.As(err, &na) {
					return false, nil
				}
				return false, err
			}
			read[w.Resource] = vals
		}
		if vals[w.Field] != w.Equals {
			return false, nil
		}
	}
	return true, nil
}

// settingsWire: the values of a settings resource as wire strings, by field.
func (c *Client) settingsWire(ctx context.Context, id string) (map[string]string, error) {
	b, err := c.bind(id, "settings")
	if err != nil {
		return nil, err
	}
	obj, order, err := b.getObjectOrder(ctx, "")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, f := range b.res.FieldsFor(b.frag) {
		if raw, ok := lookup(obj, name); ok {
			if s, err := f.WireOrdered(raw, order[name]); err == nil {
				out[name] = s
			}
		}
	}
	return out, nil
}
