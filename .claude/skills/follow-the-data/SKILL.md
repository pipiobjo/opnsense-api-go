---
name: follow-the-data
description: How this client is held to the capability data of opnsense-api-spec. Use when TestEveryStatementIsFollowed or TestModelMatchesSchema fails, when the spec published a new key or changed what a key asks of a consumer, when a write is lost or a read-back differs on a real firewall, and before adding a special case for one resource.
---

# Follow the data

The spec says what each key of its data means, how that is tested, and what a
consumer has to do (`statements.json`, published with the data; its
`docs/statements.md`). This client does it, for every resource alike.

## Wrong data is corrected in the spec

A behaviour of OPNsense that the data does not say, or says wrongly, is never
worked around here: the provider and every other user of the data would not learn
of it, and the next release undoes it. Go to `../opnsense-api-spec` and use its
skill `fix-wrong-statement`. Signs that you are about to work around it: a resource
name or a path in an `if`, a list of exceptions, a comment "OPNsense does ... here".
The only lists of names are in `opnsense/capability/paths.go`: they say which
unusual paths may be called, which is a question of safety, not of meaning.

## When a test fails

| Failure | What to do |
|---|---|
| `TestModelMatchesSchema`: keys the model does not read | add the field to `opnsense/capability/model.go`, then its duty below |
| `TestEveryStatementIsFollowed`: no entry for it | write the code that follows the duty, a test with the fake, a mutant, then the entry in `opnsense/statements_test.go` |
| the spec now asks something else | read the new words, change code and test first, the entry last |
| `TestPublishedProbes` | a check here differs from what a real firewall answered. The firewall is right: correct the check, or the spec if it describes the field wrongly |
| a path is refused when the data loads | read the controller; add the exact path to the list in `paths.go`, never a pattern |

## Adding a form

1. The model reads the key (`model.go`), the request is built in `request.go`,
   the answer is judged in `resource.go` or `service.go`.
2. The fake (`opnsense/opnsensetest`) does what the firewall does when the request
   does **not** follow the form: it loses the value and answers "saved". A fake that
   is kinder than the firewall proves nothing.
3. A test in `opnsense/forms_test.go`, on data of a real release: add the resource
   to `CORE` in `tools/testdata.sh`.
4. A mutant in `internal/mutation/mutation_test.go`. A mutant that survives means
   that the test does not test it.
5. `docs/testing.md`, claim K15.

With new data: `OPNSENSE_CAPABILITIES=<directory> go test ./opnsense/...`, and the full test on
all series with `tools/parallel.sh --data <directory>`.
