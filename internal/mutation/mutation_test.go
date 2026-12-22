// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package mutation keeps the proof that the client's most important checks
// can fail (requirement Q1(c)). Each case breaks one rule in the source and
// runs the test that guards it; the test must fail. The source files are
// not touched: the broken copy is given to the compiler with go's
// -overlay. The same technique as opnsense-api-spec's internal/mutation.
package mutation

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type mutant struct {
	name     string // the rule that is broken
	file     string // relative to the module root
	from, to string // exact text, must occur once in file
	pkg      string // package with the guarding test
	test     string // -run pattern
}

// The checks whose silent loss would hurt most: a write that did not take
// effect is an error (F6: result check, read-back, existence), read-only
// mode (F7, both layers), trust in the connection (Q2: pin, CA, path),
// no values in error texts, and what the client tells a consumer about
// secrets and verification.
var mutants = []mutant{
	{"a member of a list of objects loses its relations", "opnsense/fields.go",
		"fieldInfo(m, c.Rows.Fields[m], nil, related))", "fieldInfo(m, c.Rows.Fields[m], nil, nil))",
		"./opnsense", "^TestMembersOfRows$"},
	{"the fake firewall shows a list of objects as text on get", "opnsense/opnsensetest/fake.go",
		"\t\tif fl.Rows != nil {\n\t\t\t// get shows the objects\n", "\t\tif false {\n",
		"./opnsense/opnsensetest/", "^TestFakeRows$"},
	{"the fake firewall accepts a member naming no entry", "opnsense/opnsensetest/fake.go",
		"if offered := f.offered(mf); offered != nil && !slices.Contains(offered, obj[m]) {",
		"if offered := f.offered(mf); false && offered != nil && !slices.Contains(offered, obj[m]) {",
		"./opnsense/opnsensetest/", "^TestFakeRows$"},
	{"a set sends an unchanged list of objects", "opnsense/request.go",
		"if cur, err := f.WireOrdered(raw, order[name]); shown && err == nil && cur == s {",
		"if cur, err := f.WireOrdered(raw, order[name]); false && shown && err == nil && cur == s {",
		"./opnsense/opnsensetest/", "^TestRowsLeftOnSet$"},
	{"a set leaves out a changed list of objects", "opnsense/request.go",
		"if cur, err := f.WireOrdered(raw, order[name]); shown && err == nil && cur == s {",
		"if cur, err := f.WireOrdered(raw, order[name]); shown && err == nil && (cur == s || true) {",
		"./opnsense/opnsensetest/", "^TestRowsLeftOnSet$"},
	{"a list of objects is marked left on set without the gap", "opnsense/fields.go",
		"fi.LeftOnSet = fi.Kind == capability.KindRows && b.api.Operations[\"set\"].HasGap(capability.GapRowsLeft)",
		"fi.LeftOnSet = fi.Kind == capability.KindRows",
		"./opnsense/opnsensetest/", "^TestRowsLeftOnSet$"},
	{"the schema does not say which field names a fixed entry", "opnsense/discovery.go",
		"fi.Fixed = keyed[id][name]", "_ = keyed",
		"./opnsense", "^TestFixedInSchemas$"},
	{"the fake firewall accepts a reference to an entry that does not exist", "opnsense/opnsensetest/fake.go",
		"\t\tcase fl.ReadShape == \"select\":\n",
		"\t\tcase fl.ReadShape == \"select\" && false:\n",
		"./opnsense/opnsensetest/", "^TestFakeOffered$"},
	{"the fake firewall ignores the Fail hook", "opnsense/opnsensetest/fake.go",
		"if f.cfg.Fail != nil && f.cfg.Fail(r.Method, r.URL.Path) {",
		"if f.cfg.Fail != nil && f.cfg.Fail(r.Method, r.URL.Path) && false {",
		"./opnsense/opnsensetest/", "^TestFakeFail$"},
	{"the fake firewall keeps computed fields unchanged", "opnsense/opnsensetest/fake.go",
		"				target[k] = strconv.Itoa(1767225600 + f.stamp)\n",
		"				target[k] = strconv.Itoa(1767225600)\n",
		"./opnsense/opnsensetest/", "^TestFakeComputed$"},
	{"a version outside the data is not marked", "opnsense/fields.go",
		"OutsideData: b.readOnly != \"\",",
		"OutsideData: false,",
		"./opnsense/", "^TestTypedErrors$"},
	{"every entry is taken as changeable in place", "opnsense/fields.go",
		"Updatable: b.api.Operations[\"set\"] != nil,",
		"Updatable: true,",
		"./opnsense/", "^TestInfoUpdatable$"},
	{"the fake firewall ignores the Lose hook", "opnsense/opnsensetest/fake.go",
		"if f.cfg.Lose != nil && f.cfg.Lose(r.Method, r.URL.Path) {",
		"if f.cfg.Lose != nil && f.cfg.Lose(r.Method, r.URL.Path) && false {",
		"./opnsense/opnsensetest/", "^TestFakeLose$"},
	{"the fake firewall ignores the Refuse hook", "opnsense/opnsensetest/fake.go",
		"if f.cfg.Refuse != nil && f.cfg.Refuse(r.Method, r.URL.Path) {",
		"if f.cfg.Refuse != nil && f.cfg.Refuse(r.Method, r.URL.Path) && false {",
		"./opnsense/opnsensetest/", "^TestFakeRefuse$"},
	{"any other answer than the described one counts as stored", "opnsense/capability/model.go",
		"	return v == a.Saved, false\n",
		"	return v != \"\", false\n",
		"./opnsense/opnsensetest/", "^TestWriteAnswers$"},
	{"a refusal the data describes is not recognised", "opnsense/capability/model.go",
		"	case v == a.Failed && v != \"\":\n",
		"	case v == \"failed\":\n",
		"./opnsense/opnsensetest/", "^TestWriteAnswers$"},
	{"a field the firewall did not fill goes unnoticed", "opnsense/readback.go",
		"Got: \"\", Cause: CauseNotFilled})",
		"Got: \"\", Cause: CauseNotFilled})[:len(diffs)]",
		"./opnsense/opnsensetest/", "^TestEmptyFilled$"},
	{"an add without uuid in its answer gets no id", "opnsense/resource.go",
		"	if id == \"\" && findNew {",
		"	if id == \"\" && findNew && false {",
		"./opnsense/opnsensetest/", "^TestAddWithoutID$"},
	{"the fake firewall ignores the Normalize hook", "opnsense/opnsensetest/fake.go",
		"\t\t\t\tv = f.cfg.Normalize(st.id, k, v)\n",
		"",
		"./opnsense/opnsensetest/", "^TestFakeNormalizeAndDrop$"},
	{"a patch hotfix (26.7.10p1) is not the same release", "opnsense/capability/resolve.go",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)[^0-9.]`)",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)_`)",
		"./opnsense/capability/", "^TestResolveReal$"},
	{"the pattern checks the value as written, not as stored (ChangeCase)", "opnsense/capability/values.go",
		"	s = f.Stored(s) // the firewall checks the stored value\n",
		"",
		"./opnsense/capability/", "^TestStoredCase$"},
	{"a key the firewall does not offer passes", "opnsense/capability/values.go",
		`if !slices.Contains(offered, v) {`,
		`if !slices.Contains(offered, v) && false {`,
		"./opnsense/capability/", "^TestCheckOffered$"},
	{"published probes replayed without the keys offered then", "opnsense/capability/probes.go",
		`err = f.CheckOffered(s, vd.Offered)`,
		`err = f.CheckOffered(s, nil)`,
		"./opnsense/capability/", "^TestReplayProbes$"},
	{"CheckOffered does not read what the firewall offers", "opnsense/fields.go",
		`return errors.Join(e.Check(v), e.b.checkOffered(ctx, v))`,
		`return errors.Join(e.Check(v), nil)`,
		"./opnsense/", "^TestCheckOffered$"},
	{"rejected entry set not reported", "opnsense/resource.go",
		`if err := b.result(resp, op.Answer, "set", id); err != nil {`,
		`if err := b.result(resp, op.Answer, "set", id); err != nil && false {`,
		"./opnsense/", "^TestSetRejectedByTheFirewall$"},
	{"rejected settings set not reported", "opnsense/resource.go",
		`if err := b.result(resp, op.Answer, "set", ""); err != nil {`,
		`if err := b.result(resp, op.Answer, "set", ""); err != nil && false {`,
		"./opnsense/", "^TestSetRejectedByTheFirewall$"},
	{"failed read-back counted as success", "opnsense/readback.go",
		`return fmt.Errorf("opnsense: %s: reading back after the write: %w", b.id, err)`,
		`_ = fmt.Sprint(); return nil`,
		"./opnsense/", "^TestReadBackFailureIsAnError$"},
	{"read-back does not compare values", "opnsense/readback.go",
		`if !ok || !f.SameWire(f.Stored(sent[name]), got) {`,
		`if !ok {`,
		"./opnsense/", "^TestReadBackCatchesWhatTheServerIgnored$"},
	{"a relation field names only one resource of a family", "opnsense/fields.go",
		"				if !slices.Contains(out[k], id) {\n",
		"				if len(out[k]) == 0 {\n",
		"./opnsense/", "^TestRelationResource$"},
	{"a relation field drops its filters", "opnsense/fields.go",
		"			rel.Filters = append(rel.Filters, RelationFilter{Field: x.Field, PHP: x.PHP, Pattern: x.Pattern})\n",
		"			_ = x\n",
		"./opnsense/", "^TestRelationResource$"},
	{"the fake checks unchanged stored values on a write", "opnsense/opnsensetest/fake.go",
		"		if !creating && s == before[name] {\n",
		"		if false {\n",
		"./opnsense/opnsensetest/", "^TestFakeValidation$"},
	{"only an id parameter named uuid gives a template", "opnsense/capability/model.go",
		"	return o != nil && len(o.Params) > 0 && strings.HasSuffix(o.Params[0], \"?\")\n",
		"	return o != nil && len(o.Params) > 0 && o.Params[0] == \"uuid?\"\n",
		"./opnsense/opnsensetest/", "^TestTemplateParam$"},
	{"the fake offers entries its relation filters exclude", "opnsense/opnsensetest/fake.go",
		"					if passes(rel.Filters, st.entries[id]) && !slices.Contains(out, id) {\n",
		"					if !slices.Contains(out, id) {\n",
		"./opnsense/opnsensetest/", "^TestFakeOfferedFilters$"},
	{"the fake refuses options the firewall decides at run time", "opnsense/opnsensetest/fake.go",
		"	if len(fl.Options) > 0 && fl.StaticOptions() {\n",
		"	if len(fl.Options) > 0 {\n",
		"./opnsense/opnsensetest/", "^TestFakeDynamicOptions$"},
	{"a field add overwrites is not marked overwritten", "opnsense/fields.go",
		"	for _, op := range []string{\"add\", \"set\"} {\n\t\tif o := b.api.Operations[op]; o != nil {\n",
		"	for _, op := range []string{\"set\"} {\n\t\tif o := b.api.Operations[op]; o != nil {\n",
		"./opnsense/opnsensetest/", "^TestInfoOverwritten$"},
	{"families of one entry list keep separate entries in the fake", "opnsense/opnsensetest/fake.go",
		"			if shared, ok := lists[list]; ok && res.Kind != \"settings\" {\n",
		"			if shared, ok := lists[list]; ok && false {\n",
		"./opnsense/opnsensetest/", "^TestFakeFamilies$"},
	{"the fake does not set a family's own values", "opnsense/opnsensetest/fake.go",
		"			target[k] = v // the endpoint's own values win, as in OPNsense\n",
		"			_, _ = k, v\n",
		"./opnsense/opnsensetest/", "^TestFakeFamilies$"},
	{"the fake offers nothing where only the firewall decides", "opnsense/opnsensetest/fake.go",
		"		if keys := sampled(st, name); len(keys) > 0 {\n",
		"		if keys := sampled(st, name); false {\n",
		"./opnsense/opnsensetest/", "^TestFakeOffersSampled$"},
	{"the fake installs no plugin with AllPlugins", "opnsense/opnsensetest/fake.go",
		"		cfg.Plugins = ReleasePlugins(cfg.Data, cfg.Core)\n",
		"		cfg.Plugins = map[string]string{}\n",
		"./opnsense/opnsensetest/", "^TestFakeAllPlugins$"},
	{"the sample is not handed to a consumer", "opnsense/fields.go",
		"		in.Verified.Sample = b.sample(b.verified.Sample)\n",
		"",
		"./opnsense/opnsensetest/", "^TestInfoSample$"},
	{"read-back compares with the value sent, not as the firewall stores it", "opnsense/readback.go",
		`if !ok || !f.SameWire(f.Stored(sent[name]), got) {`,
		`if !ok || !f.SameWire(sent[name], got) {`,
		"./opnsense/opnsensetest/", "^TestFakeStoresAsTheData$"},
	{"the write conversion of the data is not applied", "opnsense/capability/values.go",
		"\tcase WriteLowerTrim:\n\t\ts = strings.Trim(asciiCase(s, CaseLower), phpSpace)\n",
		"\tcase WriteLowerTrim:\n",
		"./opnsense/capability/", "^TestStoredWrite$"},
	{"a conversion this client does not know is taken as none", "opnsense/capability/values.go",
		"\t\tdefault:\n\t\t\treturn true\n",
		"\t\tdefault:\n",
		"./opnsense/capability/", "^TestStoredWrite$"},
	{"existence by any search row, not the ID", "opnsense/search.go",
		"return r.id == id })",
		"return r.id != \"\" })",
		"./opnsense/", "^TestTemplateControllerMatchesTheID$"},
	{"a write trusts the remembered list", "opnsense/resource.go",
		`if cached && b.c.listedRecently(b.id, id) {`,
		`if b.c.listedRecently(b.id, id) {`,
		"./opnsense/", "^TestExistenceSearchIsReusedByGet$"},
	{"writes run in parallel by default", "opnsense/client.go",
		"if !c.cfg.ParallelWrites {\n\t\tkey = \"write\"\n\t}",
		"",
		"./opnsense/", "^TestWritesAreSerialisedByDefault$"},
	{"delete not confirmed", "opnsense/resource.go",
		`confirm = &ErrStillExists{Resource: b.id, ID: b.shown(id)}`,
		`confirm = nil`,
		"./opnsense/", "^TestDeleteIsConfirmed$"},
	{"read-only mode not checked by the API", "opnsense/client.go",
		"if b.c.cfg.ReadOnly {\n\t\treturn &ErrReadOnly{",
		"if false {\n\t\treturn &ErrReadOnly{",
		"./opnsense/", "^TestReadOnlyMode$"},
	{"read-only mode not checked by the transport", "internal/transport/transport.go",
		"if t.ro {\n\t\treturn fmt.Errorf(\"%w: POST %s\", ErrWriteRefused, path)",
		"if false {\n\t\treturn fmt.Errorf(\"%w: POST %s\", ErrWriteRefused, path)",
		"./internal/transport/", "^TestReadOnlyTransport$"},
	{"certificate pin not compared", "internal/transport/transport.go",
		`if !bytes.Equal(got[:], want) {`,
		`if !bytes.Equal(got[:], want) && false {`,
		"./opnsense/", "^TestTLSPinAndAuth$"},
	{"configured CA extends the system roots", "internal/transport/transport.go",
		`pool := x509.NewCertPool()`,
		`pool, _ := x509.SystemCertPool()`,
		"./opnsense/", "^TestCAReplacesSystemRoots$"},
	{"dot segments allowed in API paths", "internal/transport/transport.go",
		`if err != nil || plain == "" || plain == "." || plain == ".." {`,
		`if err != nil || plain == "" {`,
		"./internal/transport/", "^TestCheckPath$"},
	{"capability data may name paths outside the resource's controller", "opnsense/capability/paths.go",
		"if !ok || !segment.MatchString(cmd) || ",
		"if false && ok && ",
		"./opnsense/capability/", "^TestCheckRefusesForeignPaths$"},
	{"an operation's command need not fit the operation", "opnsense/capability/paths.go",
		"if known && !slices.ContainsFunc(",
		"if known && false && !slices.ContainsFunc(",
		"./opnsense/capability/", "^TestCheckRefusesForeignPaths$"},
	{"any apply endpoint accepted", "opnsense/capability/paths.go",
		`if m == nil || m[1] != module || (m[2] != controller && !isService(m[2])) {`,
		"if m == nil {",
		"./opnsense/capability/", "^TestCheckRefusesForeignPaths$"},
	{"a failed apply call is not reported as ErrApply", "opnsense/service.go",
		"ok, answer, err := c.callActivation(ctx, path, a)\n\tif err != nil {\n\t\treturn &ErrApply{Endpoint: path, Err: err}",
		"ok, answer, err := c.callActivation(ctx, path, a)\n\tif err != nil {\n\t\treturn err",
		"./opnsense/", "^TestAutoApplyCallFailureIsErrApply$"},
	{"firewall messages in ErrValidation.Error", "opnsense/errors.go",
		`strings.Join(names, ", "))`,
		`joinMap(e.Fields))`,
		"./opnsense/", "^TestValuesNeverInErrorMessages$"},
	{"an activation runs only its apply endpoint", "opnsense/activate.go",
		"	for _, ep := range strings.Fields(p) {\n",
		"	for _, ep := range strings.Fields(p)[:1] {\n",
		"./opnsense/opnsensetest/", "^TestApplyMore$"},
	{"a further apply action of any controller is accepted", "opnsense/capability/paths.go",
		"		if m == nil || m[1] != module || !isService(m[2]) && !namedActivations[p] {\n",
		"		if m == nil || m[1] != module {\n",
		"./opnsense/capability/", "^TestCheckRefusesForeignPaths$"},
	{"a name that only suggests a credential is shown", "opnsense/capability/secret.go",
		"			return !slices.Contains(reviewedNotSecret, n)\n",
		"			return false\n",
		"./opnsense/capability/", "^TestSecret(Words|Unmarked)$"},
	{"secret rule without its type filter", "opnsense/capability/secret.go",
		`if !slices.Contains(secretBases, f.Base) && !slices.Contains(secretTypes, f.Type) {`,
		`if !slices.Contains(secretBases, f.Base) && !slices.Contains(secretTypes, f.Type) && false {`,
		"./opnsense/capability/", "^TestSecretWords$"},
	{"settings echo counted as write-verified", "opnsense/fields.go",
		`return in.Kind != "settings" || slices.Contains(v.Steps, capability.StepReadBackRestore)`,
		`return true`,
		"./opnsense/", "^TestWriteVerified$"},
	{"newer core data used for an older core", "opnsense/capability/resolve.go",
		`if CompareVersions(refs[i].Version, v) <= 0 {`,
		`if true {`,
		"./opnsense/capability/", "^TestResolveCoreNeverNewer$"},
	{"an ordered list compared as a set (DEV-1)", "opnsense/capability/values.go",
		"if !f.Ordered() {",
		"if true {",
		"./opnsense/capability/", "^TestListFields$"},
	{"the answer's list order not used on read-back (DEV-1)", "opnsense/readback.go",
		"if got, err = f.WireOrdered(raw, order[name]); err != nil {",
		"if got, err = f.WireOrdered(raw, nil); err != nil || order == nil && false {",
		"./opnsense/", "^TestListOrderIsReadAndCompared$"},
	{"a change leaves out what the firewall needs with it (WireGuard peers)", "opnsense/request.go",
		"	for _, name := range op.Needs {\n",
		"	for _, name := range op.Needs[:0] {\n",
		"./opnsense/", "^TestNeedsGoWithEveryChange$"},
	{"a needed value that is not shown is left out", "opnsense/request.go",
		"		if !ok || f != nil && f.WriteOnly {\n",
		"		if !ok {\n",
		"./opnsense/", "^TestNeededValueNotShown$"},
	{"the values every change sends are left out", "opnsense/request.go",
		"	for name, s := range op.Sends {\n",
		"	for name, s := range map[string]string{} {\n",
		"./opnsense/", "^TestCertificateInputs$"},
	{"clearing a field that cannot be cleared passes", "opnsense/request.go",
		"		if s != \"\" || !f.EmptyIgnored {\n",
		"		if true || s != \"\" || !f.EmptyIgnored {\n",
		"./opnsense/", "^TestTemplates$"},
	{"the name of a fixed entry can be written", "opnsense/request.go",
		"	case name == op.Key:\n",
		"	case name == op.Key && false:\n",
		"./opnsense/", "^TestFixedEntries$"},
	{"a value outside the section an endpoint takes is sent", "opnsense/request.go",
		"	case op.Section != \"\" && ",
		"	case false && ",
		"./opnsense/", "^TestOuterAndSection$"},
	{"an add overwrites an entry with the same name", "opnsense/issue.go",
		"	if op.Replaces == \"\" {\n",
		"	if true || op.Replaces == \"\" {\n",
		"./opnsense/", "^TestTemplates$"},
	{"Add loses the secret of an API key", "opnsense/resource.go",
		"op != nil && len(op.Once) > 0 {",
		"op != nil && len(op.Once) > 0 && false {",
		"./opnsense/", "^TestIssuedKey$"},
	{"the id of an API key in error texts", "opnsense/request.go",
		"		return hiddenID\n",
		"		return id\n",
		"./opnsense/", "^TestIssuedKey$"},
	{"the id of an API key in the log", "opnsense/issue.go",
		"func (b *bound) hidden(id string) string {\n	if b.res.Issues() {\n",
		"func (b *bound) hidden(id string) string {\n	if b.res.Issues() && false {\n",
		"./opnsense/", "^TestIssuedKey$"},
	{"a tool's form is written as a setting", "opnsense/client.go",
		"	if b.api.NotStored {\n",
		"	if b.api.NotStored && false {\n",
		"./opnsense/", "^TestNotStored$"},
	{"a service that does not run goes unnoticed", "opnsense/service.go",
		"	return &ErrNotRunning{Endpoint: path, Status: s.Status}\n",
		"	return nil\n",
		"./opnsense/", "^TestServiceFollowsItsSwitch$"},
	{"a failed activation counts as success with the service on", "opnsense/service.go",
		"known && !on && state != serviceRunning",
		"known && state != serviceRunning",
		"./opnsense/", "^TestServiceFollowsItsSwitch$"},
	{"the answers that mean success are not read from the data", "opnsense/service.go",
		"	if a != nil && a.Done != nil {\n",
		"	if a != nil && a.Done != nil && false {\n",
		"./opnsense/", "^TestActivationWithItsOwnAnswer$"},
	{"a value the firewall may change is reported", "opnsense/readback.go",
		" || op.MayChange(name) {",
		" {",
		"./opnsense/", "^TestValueMayChange$"},
	{"an encoded slash passes the path check", "internal/transport/transport.go",
		"r == 0x7f || r == '/' || r == '\\\\'",
		"r == 0x7f",
		"./internal/transport/", "^TestCheckPath$"},
	{"a bad member of a list of objects passes", "opnsense/capability/rows.go",
		"			if _, err := f.Rows.Fields[k].Encode(v); err != nil {\n",
		"			if _, err := f.Rows.Fields[k].Encode(v); err != nil && false {\n",
		"./opnsense/capability/", "^TestRowsField$"},
	{"joined fields are sent one by one (the address of a virtual IP)", "opnsense/request.go",
		"	if len(op.Joins) == 0 {\n		return obj\n",
		"	if true || len(op.Joins) == 0 {\n		return obj\n",
		"./opnsense/", "^TestJoinedFields$"},
	{"a required field the firewall fills is left out of an add", "opnsense/resource.go",
		"	now = b.filled(now, op)\n",
		"",
		"./opnsense/", "^TestFilledByTheFirewall$"},
	{"a relation names a list whose ids it does not take", "opnsense/fields.go",
		"				if a.Keyed() != \"\" {\n",
		"				if a.Keyed() != \"\" && false {\n",
		"./opnsense/", "^TestRelationToFixedEntries$"},
}

// Claim (Q1(c)): every check in the table above fails when its rule is
// removed. A mutant that survives means the test lost its power; an
// anchor that no longer matches means the code changed and the table must
// follow it (the failure says which).
func TestMutantsAreKilled(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go test once per mutant")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	gobin := filepath.Join(os.Getenv("GOROOT"), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		gobin = "go"
	}
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join(root, m.file))
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(src), m.from); n != 1 {
				t.Fatalf("anchor found %d times in %s (want 1); update the mutant to the current code: %q", n, m.file, m.from)
			}
			dir := t.TempDir()
			mutated := filepath.Join(dir, filepath.Base(m.file))
			if err := os.WriteFile(mutated, []byte(strings.Replace(string(src), m.from, m.to, 1)), 0o644); err != nil {
				t.Fatal(err)
			}
			overlay, _ := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, m.file): mutated}})
			ov := filepath.Join(dir, "overlay.json")
			if err := os.WriteFile(ov, overlay, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(gobin, "test", "-count=1", "-overlay", ov, "-run", m.test, m.pkg)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOFLAGS=")
			out, err := cmd.CombinedOutput()
			switch {
			case err == nil:
				t.Errorf("mutant survived: %s still passes with %q", m.test, m.to)
			case strings.Contains(string(out), "[build failed]") || strings.Contains(string(out), "[setup failed]"):
				t.Errorf("mutant does not compile; break the rule, not the build:\n%s", out)
			case !strings.Contains(string(out), "--- FAIL"):
				t.Errorf("go test failed without a failing test:\n%s", out)
			}
		})
	}
}
