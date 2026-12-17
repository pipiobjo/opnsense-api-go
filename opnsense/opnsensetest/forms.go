// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsensetest

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// The forms of requests and answers that differ from OPNsense's standard ones,
// as the capability data describes them, with what the firewall does when a
// request does not follow them: values it was not sent are lost, an object under
// the wrong key is ignored, and the answer is "saved".

// Request is a request the fake received.
type Request struct {
	Method, Path string
	Body         map[string]any
}

// Requests lists every request with its body so far.
func (f *Firewall) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// Seed stores an entry that belongs to the firewall (a ruleset, named by its
// key) or that someone else made; values are wire strings, the rest is default.
func (f *Firewall) Seed(resource, id string, values map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.res[resource]
	if st == nil || st.settings != nil {
		f.t.Fatalf("opnsensetest: no entry list %s", resource)
	}
	e := st.blank()
	maps.Copy(e, values)
	if st.key != "" {
		e[st.key] = id
	}
	if st.entries[id] == nil {
		st.order = append(st.order, id)
	}
	st.entries[id] = e
}

// object is the object in a request body: below Outer and the wrapper, or the
// whole body.
func object(op *capability.Operation, wrapper string, body map[string]any) map[string]any {
	if op.Outer != "" {
		body, _ = body[op.Outer].(map[string]any)
	}
	if wrapper != "" {
		body, _ = body[wrapper].(map[string]any)
	}
	return body
}

// setMap stores the values of a list that is written as one object; a key the
// list does not have is ignored, and the answer is "saved".
func (st *store) setMap(op *capability.Operation, in map[string]any) {
	for id, v := range in {
		if e := st.entries[id]; e != nil {
			e[op.MapField] = fmt.Sprint(v)
		}
	}
}

// searchMap answers a list as one object; PHP writes an empty one as [].
func (st *store) searchMap(op *capability.Operation) any {
	if len(st.order) == 0 {
		return []any{}
	}
	out := map[string]any{}
	for _, id := range st.order {
		if op.MapField != "" {
			out[id] = st.entries[id][op.MapField]
			continue
		}
		e := map[string]any{"name": "server " + id}
		for k, v := range st.entries[id] {
			if e[k] = v; v == "" {
				e[k] = nil // the data's gap empty-not-shown
			}
		}
		out[id] = e
	}
	return out
}

// issue adds an entry whose values the firewall makes up (an API key).
func (f *Firewall) issue(st *store, op *capability.Operation, arg string) map[string]any {
	f.next++
	ans := map[string]any{op.Answer.Key: op.Answer.Saved, "hostname": "fake"}
	e := st.blank()
	for i, v := range strings.Split(arg, "/") {
		if i < len(op.Takes) {
			e[op.Takes[i]] = v
		}
	}
	for _, k := range op.Returns {
		e[k] = fmt.Sprintf("%s-%d", k, f.next)
		ans[k] = e[k]
	}
	for _, k := range op.Once {
		ans[k] = fmt.Sprintf("once-%s-%d", k, f.next)
	}
	id := base64.StdEncoding.EncodeToString([]byte("k" + e["key"]))
	st.entries[id] = e
	st.order = append(st.order, id)
	return ans
}

// service is a service the fake runs: it follows its switch when it is
// activated.
type service struct {
	*capability.Service
	runs     bool
	switched bool // of a Switch
	starts   int  // activations with the switch on
}

func (f *Firewall) on(s *service) bool {
	if s.Switch != "" {
		return s.switched
	}
	for _, st := range f.res {
		if op := st.api.Operations["get"]; op != nil && op.Path == s.Get && st.settings != nil {
			return st.settings[s.Enabled] == "1"
		}
	}
	return false
}

// activate lets the service behind an activation follow its switch.
func (f *Firewall) activate(path string) {
	s := f.services[path]
	if s == nil {
		return
	}
	if s.runs = f.on(s); s.runs {
		s.starts++
		s.runs = f.cfg.Starts == nil || f.cfg.Starts(path, s.starts)
	}
}

// serveService answers the status and the switch of a service.
func (f *Firewall) serveService(r *http.Request) (any, bool) {
	for _, s := range f.services {
		switch {
		case r.URL.Path == s.Status && r.Method == http.MethodGet:
			return map[string]any{"status": map[bool]string{true: "running", false: map[bool]string{true: "stopped", false: "disabled"}[f.on(s)]}[s.runs]}, true
		case s.Switch != "" && r.URL.Path == s.Switched:
			return map[string]any{"enabled": s.switched}, true
		case s.Switch != "" && strings.HasPrefix(r.URL.Path, s.Switch+"/") && r.Method == http.MethodPost:
			s.switched = strings.HasSuffix(r.URL.Path, "/1")
			return map[string]any{"status": "ok"}, true
		}
	}
	return nil, false
}

// activated is the answer of an activation that did its work.
func (f *Firewall) activated(path string) map[string]any {
	if a := f.actions[path]; a != nil && a.Done != nil {
		return map[string]any{a.Done.Key: a.Done.Values[0]}
	}
	return map[string]any{"status": "ok"}
}

// joined is an object as the firewall shows it: joined fields as one value.
func joined(op *capability.Operation, obj map[string]any) map[string]any {
	for _, j := range op.Joins {
		parts := make([]string, len(j.Fields))
		for i, f := range j.Fields {
			parts[i], _ = obj[f].(string)
			delete(obj, f)
		}
		if obj[j.Key] = ""; parts[0] != "" {
			obj[j.Key] = strings.Join(parts, j.Separator)
		}
	}
	return obj
}

// taken is an object as the firewall takes it: the joined value wins over the
// fields that are sent too.
func taken(op *capability.Operation, obj map[string]any) map[string]any {
	if len(op.Joins) > 0 {
		obj = maps.Clone(obj) // the request is kept as it came (Requests)
	}
	for _, j := range op.Joins {
		s, ok := obj[j.Key].(string)
		if !ok {
			continue
		}
		for i, p := range strings.SplitN(s, j.Separator, len(j.Fields)) {
			obj[j.Fields[i]] = p
		}
	}
	return obj
}
