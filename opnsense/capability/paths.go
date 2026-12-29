// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// The data decides which requests are sent with the user's API key, so its
// paths are held to the shape of an OPNsense MVC resource. Data that names
// any other path (for example /api/core/firmware/poweroff as an "add") is
// refused as a whole.

// opCommands lists, per operation the client sends, the commands its path
// may end in (the command starts with one of them); acmeclient names its
// set command "update". An operation name not listed is never sent.
var opCommands = map[string][]string{
	"search": {"search"}, "get": {"get"}, "add": {"add"},
	"set": {"set", "update"}, "del": {"del"}, "toggle": {"toggle"},
}

// namedPaths are the operations whose path does not say what they do, as
// "<operation> <resource> <path>": reviewed one by one, never by a pattern.
var namedPaths = map[string]bool{
	"search ids/settings#files.file /api/ids/settings/listRulesets":                          true,
	"search ids/settings#fileTags.tag /api/ids/settings/getRulesetproperties":                true,
	"search openvpn/export#servers.server /api/openvpn/export/providers":                     true,
	"set openvpn/export#servers.server /api/openvpn/export/storePresets":                     true,
	"add captiveportal/template#templates.template /api/captiveportal/template/saveTemplate": true,
	"set captiveportal/template#templates.template /api/captiveportal/template/saveTemplate": true,
	"add captiveportal/service#templates.template /api/captiveportal/service/saveTemplate":   true,
	"set captiveportal/service#templates.template /api/captiveportal/service/saveTemplate":   true,
	"add auth/user_api_key#apikey /api/auth/user/addApiKey":                                  true,
}

// namedActivations are the activations outside a service controller,
// reviewed one by one.
var namedActivations = map[string]bool{
	"/api/acmeclient/settings/fetchCronIntegration":    true,
	"/api/acmeclient/settings/fetchHAProxyIntegration": true,
	"/api/haproxy/maintenance/fetchCronIntegration":    true,
}

// switchPaths are the endpoints that switch a service without a settings
// field, and those that say how it is switched; reviewed one by one.
var switchPaths = map[string]string{"/api/ipsec/connections/toggle": "/api/ipsec/connections/isEnabled"}

var (
	segment      = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	applyRe      = regexp.MustCompile(`^/api/([A-Za-z0-9_]+)/([A-Za-z0-9_]+)/(reconfigure|apply)$`)
	actionRe     = regexp.MustCompile(`^/api/([A-Za-z0-9_]+)/([A-Za-z0-9_]+)/([A-Za-z0-9_]+)$`)
	controllerRe = regexp.MustCompile(`^/api/([A-Za-z0-9_]+)/([A-Za-z0-9_]*service)/(reconfigure|status)$`)
)

func isService(controller string) bool { return strings.HasSuffix(controller, "service") }

// checkPaths checks the paths of a resource: every operation is
// /api/<module>/<controller>/<command> with the module and controller of
// the resource's identifier and a command that fits the operation
// (checkOperation), the apply endpoint is
// /api/<module>/<controller>|service|<x>service/reconfigure|apply (a
// service controller of the module, as maltrail's serverservice), and a
// further action /api/<module>/service|<x>service/<command> or one of
// namedActivations in the module.
func checkPaths(id string, a *API) []error {
	var errs []error
	base, _, _ := strings.Cut(id, "#")
	base, _, _ = strings.Cut(base, "@")
	module, controller, _ := strings.Cut(base, "/")
	if !segment.MatchString(module) || !segment.MatchString(controller) {
		return []error{fmt.Errorf("identifier is not <module>/<controller>")}
	}
	for _, op := range slices.Sorted(maps.Keys(a.Operations)) {
		if err := checkOperation(id, op, "/api/"+module+"/"+controller+"/", a); err != nil {
			errs = append(errs, fmt.Errorf("operation %s: %w", op, err))
		}
	}
	if a.Apply != "" {
		m := applyRe.FindStringSubmatch(a.Apply)
		if m == nil || m[1] != module || (m[2] != controller && !isService(m[2])) {
			errs = append(errs, fmt.Errorf("apply endpoint %q is not /api/%s/%s|<x>service/reconfigure|apply", a.Apply, module, controller))
		}
	}
	if len(a.ApplyMore) > 0 && a.Apply == "" {
		errs = append(errs, fmt.Errorf("further apply actions without an apply endpoint"))
	}
	for _, p := range a.ApplyMore {
		m := actionRe.FindStringSubmatch(p)
		if m == nil || m[1] != module || !isService(m[2]) && !namedActivations[p] {
			errs = append(errs, fmt.Errorf("further apply action %q is not /api/%s/<x>service/<command>", p, module))
		}
	}
	if len(a.ApplyOthers) > 0 && a.Apply == "" {
		errs = append(errs, fmt.Errorf("activations of other services without an apply endpoint"))
	}
	for _, o := range a.ApplyOthers {
		if o == nil || actionRe.FindStringSubmatch(o.Path) == nil {
			errs = append(errs, fmt.Errorf("activation of another service %v is not /api/<module>/<controller>/<action>", o))
			continue
		}
		for _, w := range o.When {
			if w == nil || w.Resource == "" || w.Field == "" {
				errs = append(errs, fmt.Errorf("activation %s: a condition without resource or field", o.Path))
			}
		}
	}
	return errs
}

// checkOperation: the command starts with a word that fits the operation.
// Two more forms: the node a controller serves several lists by, named like
// the list itself (os-relayd: settings/set/host), and an add that is the
// set called without an entry (os-tinc, os-relayd).
func checkOperation(id, op, prefix string, a *API) error {
	o := a.Operations[op]
	if o == nil {
		return fmt.Errorf("is null")
	}
	if namedPaths[op+" "+id+" "+o.Path] {
		return nil
	}
	cmd, ok := strings.CutPrefix(o.Path, prefix)
	cmd, node, nodes := strings.Cut(cmd, "/")
	if !ok || !segment.MatchString(cmd) || nodes && (!segment.MatchString(node) || node != a.ModelPath && node != o.Section) {
		return fmt.Errorf("path %q is not %s<command>", o.Path, prefix)
	}
	allowed, known := opCommands[op]
	if set := a.Operations["set"]; op == "add" && set != nil && set.Path == o.Path {
		allowed = opCommands["set"]
	}
	if known && !slices.ContainsFunc(allowed, func(c string) bool { return strings.HasPrefix(strings.ToLower(cmd), c) }) {
		return fmt.Errorf("command %q does not fit the operation", cmd)
	}
	return nil
}

// checkService checks the paths a service is read and described by: the
// client reads Status, Get and Switched, and consumers may write through Set
// and Switch. All are in the module of the activation.
func checkService(action string, s *Service) error {
	m := controllerRe.FindStringSubmatch(action)
	if m == nil {
		return fmt.Errorf("service of %q, which is no reconfigure of a service", action)
	}
	if s.Status != "/api/"+m[1]+"/"+m[2]+"/status" {
		return fmt.Errorf("status %q is not that of %s", s.Status, action)
	}
	if s.Switch != "" || s.Switched != "" {
		if want, ok := switchPaths[s.Switch]; !ok || s.Switched != want {
			return fmt.Errorf("switch %q, read from %q, is not known", s.Switch, s.Switched)
		}
	}
	if s.Get == "" && s.Set == "" {
		return nil
	}
	get, set := actionRe.FindStringSubmatch(s.Get), actionRe.FindStringSubmatch(s.Set)
	if get == nil || set == nil || get[3] != "get" || set[3] != "set" || get[2] != set[2] || get[1] != set[1] ||
		get[1] != m[1] && !sharedServices[action] {
		return fmt.Errorf("settings %q and %q are not those of /api/%s", s.Get, s.Set, m[1])
	}
	return nil
}

// sharedServices: activations of a service another module's settings switch
// (os-web-proxy-sso extends the web proxy).
var sharedServices = map[string]bool{"/api/proxysso/service/reconfigure": true}
