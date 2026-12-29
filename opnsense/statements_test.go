// SPDX-FileCopyrightText: 2026 opnsense-api-go contributors
// SPDX-License-Identifier: BSD-2-Clause

package opnsense

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-go/opnsense/capability"
)

// duty is what the client does because of one statement of the data: the words
// of the spec's list when it was written, and the tests that show it. Changed
// words are a changed duty: read it, change the code, then this entry.
type duty struct {
	says  string
	tests string
	// silent: why no code names the key
	silent string
}

// duties has every key of statements.json with a duty for a consumer. An entry
// for a key whose data is wrong is no way out: wrong data is corrected in the
// spec (.claude/skills/follow-the-data).
var duties = map[string]duty{
	"api.wrapper":           {says: "wrap the object in it; absent: the object is the whole body", tests: "TestEntriesCycle TestFixedEntries"},
	"api.apply":             {says: "call it after changes, and say when it fails", tests: "TestResourceApply TestApplyNeedsAnExplicitOK"},
	"api.apply_more":        {says: "call all of them, in this order", tests: "TestResourceApply TestActivationWithItsOwnAnswer"},
	"api.apply_others":      {says: "after apply and apply_more call each whose when holds (read the settings resource it names), once per apply, and say when one fails", tests: "TestApplyOthers"},
	"api.not_stored":        {says: "do not offer it as a setting", tests: "TestNotStored"},
	"api.operations":        {says: "refuse an operation that is missing", tests: "TestTypedErrors TestFixedEntries"},
	"api.gaps":              {says: "read back and report a difference with the gap as its cause", tests: "TestReadBackCause"},
	"operation.path":        {says: "accept only paths of the resource's own module and controller", tests: "TestCheckRefusesForeignPaths"},
	"operation.methods":     {says: "use one of them", tests: "TestListPagesAndGetOnlySearch"},
	"operation.params":      {says: "a get without its optional id answers with the template of a new entry", tests: "TestOfferedOptions"},
	"operation.wrapper":     {says: "prefer it over the one of the api", tests: "TestExportPresets"},
	"operation.outer":       {says: "add it in requests of add and set, expect it in the answer of get", tests: "TestOuterAndSection"},
	"operation.section":     {says: "send and compare this section only", tests: "TestOuterAndSection"},
	"operation.forced":      {says: "refuse a value for them", tests: "TestNothingIsSentThatTheVersionDoesNotHave TestCheck"},
	"operation.computed":    {says: "refuse a value for them; offer what is read as an output", tests: "TestCheck TestIssuedKey"},
	"operation.may_compute": {says: "offer them, and accept another value than the one sent", tests: "TestValueMayChange"},
	"operation.requires":    {says: "check it first and name it when it is not true; change no settings on its own", tests: "TestRequires"},
	"operation.joins":       {says: "join them in a request, split the value that is read", tests: "TestJoinedFields"},
	"operation.needs":       {says: "send the stored value with every change that does not set them, in an add the default", tests: "TestNeededDefault TestNeedsGoWithEveryChange TestNeededValueNotShown"},
	"operation.sends":       {says: "add them to every change", tests: "TestCertificateInputs"},
	"operation.transformed": {says: "do not compare them on read-back", tests: "TestTransformedFieldIsWrittenNotCompared"},
	"operation.adds":        {says: "leave them out of the object", tests: "TestRealDataFieldsAndVariants", silent: "Get decodes the fields of the data only"},
	"operation.answer":      {says: "judge the answer by it, else by saved and deleted", tests: "TestExportPresets TestWriteAnswers"},
	"operation.key":         {says: "put its value into the path, percent-encoded; never send the field; no add, no delete", tests: "TestFixedEntries"},
	"operation.map":         {says: "read the list first: an unknown key answers saved and is lost", tests: "TestListReadAsOneObject TestExportPresets"},
	"operation.map_field":   {says: "send the values by key", tests: "TestListReadAsOneObject"},
	"operation.id_field":    {says: "put the id into the body, not into the path", tests: "TestTemplates"},
	"operation.replaces":    {says: "search first and refuse", tests: "TestTemplates"},
	"operation.in_use":      {says: "say before a deletion which entries it deletes or changes with it and which keep naming an entry that is gone; on a refusal show the firewall's message, which names the referring entries; replace a referred-to entry by creating the new one first", tests: "TestDeleteFollowsData TestDeleteRefused"},
	"api.staged":            {says: "apply before writing another resource that names a new entry, or say why the firewall does not offer it yet", tests: "TestNotActive TestStagedWithTheFake"},
	"operation.takes":       {says: "build the path from them", tests: "TestIssuedKey"},
	"operation.returns":     {says: "find the entry by them", tests: "TestNewEntry"},
	"operation.once":        {says: "hand them to the caller, never log them", tests: "TestIssuedKey"},
	"operation.gaps":        {says: "handle the codes it knows, treat the others as not fully described", tests: "TestReadBackCause TestSilentDelete TestTemplates TestRowsLeftOnSet"},
	"action.done":           {says: "take these for success, else only ok", tests: "TestActivationWithItsOwnAnswer TestApplyNeedsAnExplicitOK"},
	"action.service":        {says: "after failed: off and not running is success; after ok: on and stopped means activate once more, then report", tests: "TestServiceFollowsItsSwitch TestServiceSwitchedElsewhere"},
	"field.read_shape":      {says: "read a select by its selected keys, rows as a list of objects", tests: "TestWireAndDecode"},
	"field.multiple":        {says: "a list; where absent, refuse several", tests: "TestListFields TestEncode"},
	"field.required":        {says: "refuse the empty value", tests: "TestReplayProbes"},
	"field.volatile":        {says: "offer it as an output, not as a setting, unless input", tests: "TestVolatileRefusedTransformedChecked TestCertificateInputs"},
	"field.stored_in":       {says: "an ordinary field; warn when both places are managed", tests: "TestWhatAConsumerMustKnow"},
	"field.input":           {says: "offer it as write-only, send it with an add, never compare it", tests: "TestCertificateInputs"},
	"field.list":            {says: "an ordered list or a set", tests: "TestListFields TestListOrderIsReadAndCompared"},
	"field.rows":            {says: "check every member before writing; the firewall names none", tests: "TestRowsField"},
	"field.server_set":      {says: "offer it as an output, not as a setting", tests: "TestServerSetFieldsAndOptionLists"},
	"field.numbered":        {says: "offer it, and take the firewall's number where none is given", tests: "TestWhatAConsumerMustKnow"},
	"field.write_only":      {says: "do not compare it on read-back; treat it as a secret", tests: "TestWriteOnlyFieldIsNotReadBack TestWriteOnlyFieldsAreNotDecoded"},
	"field.empty_ignored":   {says: "refuse to clear it", tests: "TestTemplates"},
	"field.empty_filled":    {says: "send it empty with an add that has no value for it, keep the value read", tests: "TestEmptyFilled TestFilledByTheFirewall"},
	"field.default":         {says: "use it for a plan, not for a request", tests: "TestFieldInfoInvalidDefault"},
	"field.options":         {says: "refuse others only where the list is complete", tests: "TestStaticOptions"},
	"field.relations":       {says: "resolve references, and send an id the firewall offers", tests: "TestRelationResource TestCheckOffered"},
	"field.limits":          {says: "check before sending; see the keys below", tests: "TestReplayProbes"},
	"field.gaps":            {says: "as for operation.gaps", tests: "TestReadBackCause"},
	"limits.minimum":        {says: "compare as a decimal number", tests: "TestRangeWithDecimals"},
	"limits.maximum":        {says: "compare as a decimal number", tests: "TestRangeWithDecimals"},
	"limits.pattern":        {says: "the first match must be the whole value", tests: "TestCheckText"},
	"limits.offered":        {says: "read the offered keys first", tests: "TestCheckOffered"},
	"limits.case":           {says: "compare the converted value", tests: "TestStoredCase"},
	"limits.write":          {says: "compare the converted value", tests: "TestStoredWrite"},
	"limits.format":         {says: "check the kinds it knows, leave others to the firewall", tests: "TestFormats"},
}

// TestEveryStatementIsFollowed: every key of the data that asks something of a
// consumer has an entry above with the spec's words, code that reads the key, and
// tests that exist. With OPNSENSE_CAPABILITIES it checks published data.
func TestEveryStatementIsFollowed(t *testing.T) {
	raw, err := os.ReadFile("capability/testdata/forms/statements.json")
	if dir := os.Getenv("OPNSENSE_CAPABILITIES"); dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, "statements.json")); err == nil {
			raw = b
		} else {
			t.Logf("published data without statements.json: the copy in testdata is checked (%v)", err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Statements []struct{ Key, Consumer string }
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	code, tests := sources(t)
	types := map[string]reflect.Type{"api": reflect.TypeFor[capability.API](), "operation": reflect.TypeFor[capability.Operation](),
		"action": reflect.TypeFor[capability.Action](), "field": reflect.TypeFor[capability.Field](), "limits": reflect.TypeFor[capability.Limits]()}
	seen := map[string]bool{}
	for _, s := range list.Statements {
		if s.Consumer == "" {
			continue
		}
		seen[s.Key] = true
		d, ok := duties[s.Key]
		if !ok {
			t.Errorf("%s: the spec asks %q, and the client has no entry for it", s.Key, s.Consumer)
			continue
		}
		if d.says != s.Consumer {
			t.Errorf("%s: the spec now asks %q; the client was written for %q", s.Key, s.Consumer, d.says)
		}
		for _, name := range strings.Fields(d.tests) {
			if !strings.Contains(tests, "func "+name+"(") {
				t.Errorf("%s: no test %s", s.Key, name)
			}
		}
		kind, key, _ := strings.Cut(s.Key, ".")
		goName := fieldOf(types[kind], key)
		used := goName != "" && regexp.MustCompile(`\.`+goName+`\b`).MatchString(code)
		if !used && d.silent == "" || d.tests == "" {
			t.Errorf("%s: no code reads %s.%s", s.Key, kind, goName)
		}
		if used && d.silent != "" {
			t.Errorf("%s: code reads it, and the entry says that none does", s.Key)
		}
	}
	if len(seen) < 50 {
		t.Fatalf("only %d statements with a duty; the file is not what it was", len(seen))
	}
	for key := range duties {
		if !seen[key] {
			t.Errorf("%s: no longer asked by the spec", key)
		}
	}
}

// fieldOf is the Go field with this JSON name, "" without one.
func fieldOf(t reflect.Type, key string) string {
	for i := 0; t != nil && i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name == key {
			return t.Field(i).Name
		}
	}
	return ""
}

// sources returns the code of the client, without comments, and its tests.
func sources(t *testing.T) (code, tests string) {
	t.Helper()
	comment := regexp.MustCompile(`(?m)//.*$`)
	for _, dir := range []string{".", "capability", "opnsensetest"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no Go files in %s: %v", dir, err)
		}
		slices.Sort(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.HasSuffix(f, "_test.go"):
				tests += string(b)
			case dir != "opnsensetest": // the fake follows the data too, which is no proof
				code += comment.ReplaceAllString(string(b), "")
			}
		}
	}
	return code, tests
}

// TestNewEntry: the entry an add made is found by the values its answer returned,
// and no entry is guessed when that does not single one out.
func TestNewEntry(t *testing.T) {
	row := func(id, key string) searchRow { return searchRow{id, map[string]any{"key": key}} }
	op := &capability.Operation{Returns: []string{"key"}}
	before := []searchRow{row("a", "1")}
	for _, tc := range []struct {
		name  string
		after []searchRow
		want  string
	}{
		{"one new", []searchRow{row("a", "1"), row("b", "2")}, "b"},
		{"two new, one with the returned key", []searchRow{row("b", "2"), row("c", "3")}, "c"},
		{"two new, none with it", []searchRow{row("b", "2"), row("c", "4")}, ""},
		{"none new", before, ""},
	} {
		if got := newEntry(op, before, tc.after, map[string]any{"key": "3"}); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
