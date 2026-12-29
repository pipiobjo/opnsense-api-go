# Testing

What "the client works" means, which test shows each part of it, how we
know those tests can fail, and what is not tested. The requirements (IDs
F, Q, C) are in
[opnsense-api-spec/docs/requirements.md](https://github.com/pipiobjo/opnsense-api-spec/blob/main/docs/requirements.md).

## What has to be true

The client is correct when these claims hold on every supported OPNsense
series (the two newest, today 26.1 and 26.7; older series are frozen in
the data, tested without a VM only), core and plugins:

| # | Claim | Requirement |
|---|---|---|
| K1 | It finds out which core and plugin versions the firewall runs and resolves each to the data that describes it; it never uses data newer than the installed version and refuses a series it has no data for. | F2 |
| K2 | Nothing is sent that the resolved version does not have: unknown resources, fields, operations, option values, wrongly typed values, values outside the published limits (a required field left empty, an integer outside its range, a text the pattern refuses, a forbidden character, an address, host name, MAC address, URL or port of the wrong form), and fields the firewall sets itself are refused before a request leaves. | F6 |
| K3 | A write that did not take effect is an error: every add and set is read back and compared; toggle and delete are confirmed. | F6 |
| K4 | It reads every resource the data marks as verified, on a real firewall, and decodes the values. | F1, F2 |
| K5 | It treats OPNsense's answer shapes and conventions correctly (option maps, empty objects as `[]`, IDs that are not UUIDs, uncounted rows, silent deletes, blank templates for unknown IDs). | F6 |
| K6 | Credentials stay secret and the connection is authenticated: TLS verified by default, pin or CA as configured (a configured CA is the only one trusted), no redirects, credentials never in errors or logs, field values never in error text (they may be secrets; this includes the firewall's validation messages and error pages, which quote values), no input can leave the API path. | Q2 |
| K7 | Crafted capability data or crafted answers cannot crash the client or make it read outside its data directory, and crafted data cannot make it send a request outside the resource's own controller: operation paths are `/api/<module>/<controller>/<command>` of the resource's identifier with a command that fits the operation, apply endpoints the module's service or the resource's controller (`reconfigure`, `apply`). | Q2 |
| K8 | What the fake firewall in the unit tests assumes about OPNsense is still true. | Q1 |
| K9 | In read-only mode nothing that changes the firewall is sent, by two independent checks (the API methods and the transport), and every read keeps working. | F7 |
| K10 | One rule says which fields hold secrets (`FieldInfo.Secret`): every write-only field and the credential fields a short name list misses (passphrase, community, `*_pass`, credentials, OTP seeds), not integers, booleans or options whose names look alike. | Q2 |
| K11 | It says honestly what was tested: `Info().WriteVerified()` only where read and write passed on data describing this version (not a skipped write, not a settings write that only echoed the current value, not a version the data lacks); the format's keys are all read or deliberately ignored, also in the newest published data. | F3, Q1 |
| K12 | A consumer can list and describe resources without rebuilding the client's rules: `Resources()` lists exactly what binds on this firewall; `Schemas(data)` describes every resource over all versions without a firewall, with type changes between versions as explicit conflicts; `OfferedOptions` lists what the firewall offers for a field now (runtime options such as certificates, without the empty choice), and a field that is no selection or that the version lacks is an error. | F3, Q6 |
| K13 | A consumer (provider, MCP server) can test against a fake firewall (`opnsense/opnsensetest`) that serves every resource the data has for a chosen core and plugin set, with OPNsense's generic answer shapes and refusals, without a VM. | Q1, Q6 |
| K14 | Newer data of format 1 keeps it correct without an update: unknown keys are ignored, a value it does not know in an open list of values is treated as the spec says (an unknown format is left to the firewall, an unknown status is no pass, an unknown step changes nothing), and a new value in a closed list is refused, not guessed (spec `docs/capabilities.md`, Lists of values). | F3, Q4 |
| K15 | It follows every form of request, answer and activation the data describes where OPNsense would otherwise lose or ignore something and answer "saved": values that must go with every change (a WireGuard peer loses its instances without them), entries named by a key of the firewall, lists read as one object, ids in the body, adds that would overwrite, keys shown once, services that do not follow their switch. Every key of the data that asks something of a consumer (`statements.json` of the spec) has code and a test. | F6, Q1 |

## Test layers

| Layer | Where | Runs | Shows | Cannot show |
|---|---|---|---|---|
| Unit tests against a fake firewall | `opnsense/*_test.go`, `internal/transport/*_test.go`; the exported data-driven fake `opnsense/opnsensetest` for consumers | every `go test`, every push and pull request | each rule, error, refusal and TLS mode, including that a refused write sent nothing | whether OPNsense really behaves like the fake (that is K8) |
| Unit tests on real data | `opnsense/capability/*_test.go` with data of all 35 core versions (`testdata/`, trimmed by `tools/testdata.sh`) | same | resolution over the real version history; value encoding; the model matches the format's schema | behaviour of a live firewall |
| Fuzz targets | `FuzzWireDecode`, `FuzzLoad`, `FuzzCheckID`, `FuzzCheckPath` | seeds with every `go test`; 10 s of generated input per target in CI | no panic, no path escape, for any input; generic, so they need no change when OPNsense's API changes | logic errors that do not crash |
| Vulnerability check | `tools/ci/vulncheck.sh` (govulncheck) | every push, pull request and release, and after new spec data | no known vulnerability with a fix in code the client calls, for the Go release CI builds with | vulnerabilities not yet known |
| Recorded behaviour | `test/integration/recorded_test.go` | integration runs | the fake's assumptions, checked with raw HTTP calls that bypass the client | — |
| Integration | `test/integration/integration_test.go` on a throwaway VM with every plugin | newest release of the newest series on every push and pull request and when the spec publishes new data; newest release of each tested (not frozen) series weekly (Monday) and before a release | the client end to end on every verified resource | resources without a verified sample; older releases of a series |
| Integration, parallel (local only) | `tools/parallel.sh`: the same tests split over plugin groups, one fresh VM each, the core on one of them, plus one VM per release that installs every plugin together | before a push, instead of three serial VM runs | the same as the integration layer, merged per series ("Parallel local runs") | as above |
| Test matrix | `tools/ci/matrix.sh` (the newest release of each series whose current build has a contract test result; used by `tools/ci/catalog.sh` and by the spec's `tools/chain-check.sh`), tested by `tools/ci/matrix_test.sh` (an unverified newest build, an unverified series, number order and a frozen series; dropping the verified condition makes it fail) | every push and pull request | which releases the integration tests and the provider take | — |

The integration tests run only against a VM on `127.0.0.1` (C1). They
refuse any other target.

## Claims and their tests

| Claim | Tests |
|---|---|
| K1 | `TestDetectExact`, `TestInstanceReportsDataID`, `TestDetectHotfixIsANote`, `TestDetectAssumedAndRefused`, `TestDetectionFallbackOnlyOnForbidden`, `TestDetectionWithoutFirmwarePrivilege`, `TestResolveReal`, `TestResolveRefuse`, `TestResolveNearestOlderCore`, `TestResolveCoreNeverNewer`, `TestResolveNewerSeriesIsTypedError`, `TestResolveNewerSeriesReadOnly` (a newer series is read with the newest data, every package read-only), `TestResolveFrozenSeries` (a series the data marks frozen is resolved as usual, marked and warned about), `TestResolvePluginBetweenKnownVersions`, `TestResolvePluginOlderThanData`, `TestResolveCoreOlderThanData`, `TestRefuseCoversPackageWithoutSeriesData`, `TestResolveOtherCoresOnlyIsANote`, `TestCompareVersions` (the published table `version-order.json`, the same file the spec tests), `TestVersionsWithLetters`, `TestReadOnlyPackageRefusesWrites` (also: `Info.OutsideData` for a package older than the data, and for a newer series in `TestTypedErrors`), `TestInstanceIsACopy`; on the VM `TestDetectionResolves` |
| K2 | `TestNothingIsSentThatTheVersionDoesNotHave`, `TestCheck`, `TestInfo`, `TestFieldOfAnotherVersion`, `TestResourceNotAvailable`, `TestEncode`, `TestReplayProbes` (every probe the spec published, run through the value check, for a field that accepts only offered keys against the keys offered when the probe ran: a value the firewall rejected must fail it, one it accepted must pass; a missing limit shows), `TestPublishedProbes` (the same over the real data; in CI, job `data`, on the pinned data, which must contain probes; every published probe is replayed, also on fields with `model-validation`, where the spec publishes only verdicts about the field's own values), `TestFormats` (each format at the edges where PHP's checks and Go's libraries differ: zone indices, leading zeros, MAC lengths, the host name list loop of the PHP code, port ranges and service names), `TestRowsField` (a list of objects is checked member by member), `TestRangeWithDecimals` (limits of a number with decimals), `TestCheckText` (pattern per element, length, forbidden characters, a byte pattern counting bytes), `TestStaticOptions` (options are the complete list for a core OptionField unless the firewall decides them at run time), `TestFieldInfoInvalidDefault` (a default the firewall would refuse is not offered as one), `TestServerSetFieldsAndOptionLists`, `TestVolatileRefusedTransformedChecked`, `TestTypedErrors`, `TestFieldsAndGetRaw`, `TestValidationFromTheFirewall`; on the VM `TestEveryVerifiedResource` (`Check` lets through what the firewall accepted, complete option lists equal what it offers) |
| K3 | `TestEntriesCycle`, `TestNilClearsAField`, `TestWritesAreSerialisedByDefault`, `TestSetRejectedByTheFirewall`, `TestReadBackFailureIsAnError`, `TestSettings`, `TestReadBackCatchesWhatTheServerIgnored`, `TestSameWire`, `TestReadBackCause` (custom-save of the resource or of its write operation names the cause; `Info.CustomSave` says so beforehand), `TestToggle`, `TestToggleReadsBack`, `TestDeleteIsConfirmed`, `TestSilentDelete`, `TestTransformedFieldIsWrittenNotCompared`, `TestWriteOnlyFieldIsNotReadBack`, `TestAutoApply`, `TestAutoApplyAfterReadBack`, `TestAutoApplyCallFailureIsErrApply`, `TestApplyNeedsAnExplicitOK`, `TestApplyKeepsWritesDuringTheCall`, `TestLocksRespectTheContext`, `TestResourceApply`, `TestResourceApplyInANewProcess`, `TestLostAnswerMarksPending`, `TestPostOutcomeUnknown`, `TestOwnError` (OPNsense's own error answer kept in full on `HTTPError`, a hidden ID replaced, not in `Error()`), `TestDeleteFollowsData` (what deleting an entry does to the entries that name it follows the data's `in_use`, an effect per field: refused, deleted with it, removed from the field, kept naming an entry that is gone, another effect while the field names other entries too, an effect the apply does, or, without a statement, left as they are; `Info` says the same beforehand in `Relation.OnDelete`, `OnDeleteWithOthers`, `OnDeleteOnApply`), `TestDeleteRefused` (the fake refuses to delete an entry another one refers to, as OPNsense's `delBase` does: `ErrDeleteRefused` naming the referrer, the entry stays, nothing pending, the deletion succeeds once the referrer is gone; deleted and then an error message stays an unknown outcome, through the fake's `Raise` hook; on the VM 26.7.11p3 os-nginx answers exactly so, 2026-12-22), `TestKeaNamesReachUnbound` (on the VM 26.7.11p3, 2026-12-29: with Unbound registering static mappings a Kea reservation's name is in its local data after the write's activation, a rename replaces it, a deletion removes it; with data without `apply_others` it fails), `TestDeleteRefusedCore` (on the VM, where the data says so; where it says nothing, as the frozen 25.7 data of generator 0.40, the client reports what the firewall did, no error with the subnet gone or a refusal with it still there: the core refuses to delete a Kea subnet a reservation refers to, `ErrDeleteRefused` names the reservation, the subnet stays, nothing pending, deleted once the reservation is gone; 26.7.11p3, 2026-12-23); on the VM `TestOSPFNeighborCycle`, `TestSettingsSetAndRestore`, `TestEveryVerifiedResource` |
| K4 | `TestEveryVerifiedResource` (on a parallel run, `TestMergedGroups` adds up its VMs and checks the floor of the series), `TestWireAndDecode`, `TestWireSingleSelectEmptyAndZero` (25.7 marks the empty choice of a single select for "0" too: the value is "0"), `TestListFields` (lists without `multiple`, the data's separator, order kept where the data says so), `TestSelectionOrder`, `TestListOrderIsReadAndCompared` (the answer's order of selected keys), `TestOneOddFieldDoesNotHideTheOthers`, `TestWriteOnlyFieldsAreNotDecoded`, `TestRealDataFieldsAndVariants`; on the VM `TestListFieldsKeepOrder` (an alias content list and a Kea subnet's DNS servers written out of sorted order read back in that order, also after a set in the other order) |
| K5 | `TestExistenceWithoutASearch` (one GET decides where get answers `[]`; the probe once per list and client), `TestProbeErrorLeavesItToTheSearch`, `TestUnreadableGetLeavesItToTheSearch`, `TestRows`, `TestFind`, `TestRowsOnlyWhatTheSearchShowsAsGetDoes`, `TestRowsKeepSelectFields`, `TestBadIDsAreRefused`, `TestNonUUIDIDsAreAccepted`, `TestBlankTemplateIsNotAnEntry`, `TestGetFullTemplateIsNotFound`, `TestTemplateControllerMatchesTheID` (another existing entry does not make a deleted one exist), `TestExistenceSearchIsReusedByGet` (one search for N reads; writes never trust it), `TestListPagesAndGetOnlySearch`, `TestIsSearch`, `TestListNoticesMissingRows`, `TestSearchWithUncountedRows`, `TestApplyAcceptsResultOK`, `TestApplyAcceptsConfigdOK` (`{"response": "OK"}`, the output of a configd script, is success; any other output is not), `TestSetPath`, `TestCall` |
| K6 | `TestTLSPinAndAuth`, `TestTLSWithCA`, `TestCAReplacesSystemRoots` (a configured CA replaces the system roots), `TestHTTPClientWithTLSIsRefused`, `TestCredentialsNeverInErrorsOrLogs`, `TestValuesNeverInErrorMessages`, `TestRawAnswersAreTruncated` (the raw answers kept in errors stay at 300 bytes), `TestBrokenJSONIsNotQuoted`, `TestConfigChecks`, `TestQueryRedirectAndSize`, `TestErrorsAndRequestShape`, `TestGetIsRetriedPostIsNot`, `TestReadRetries`, `TestPostNeverSentIsRetried` (a write that never reached the firewall is retried, once written never), `TestDefaultTransportUsesHTTP2`, `TestUnauthorizedAndForbiddenDiffer`, `TestCheckPath`, `FuzzCheckPath`, `FuzzCheckID` |
| K7 | `TestLoadBounded`, `TestLoadFromEmbed` (data embedded with `go:embed`, ADR 0003), `TestCapabilityDirSymlinkOutside`, `TestLoadRefusesEscapingFileNames`, `TestLoadRefusesOtherFormat`, `TestCheckFindsBrokenReferences`, `TestCheckRefusesForeignPaths`, `TestCheckNullEntriesWithoutPanic`, `TestBrokenDataIsAnErrorNotAPanic`, `TestModelMatchesSchema`, `FuzzLoad`, `FuzzWireDecode` |
| K9 | `TestReadOnlyMode` (every changing method refused, only GETs and the search POST reach the fake, its state unchanged), `TestReadOnlyConfig`, `TestReadOnlyTransport` (the transport alone refuses every other POST and every GET outside its list); on the VM `TestReadOnlyClientChangesNothing` (every resource read, every change refused, `config.xml` byte-identical afterwards) |
| K10 | `TestSecretWords`, `TestSecretGolden` (every field the rule marks in the published data state `ca274379e206e7eb`, reviewed in `opnsense/capability/testdata/secret/golden.txt`), `TestSecretUnmarked` (every free-text field whose name suggests a credential and that the rule does not mark, reviewed in `unmarked.txt`; a name that only suggests one is hidden until reviewed), `TestInfo` |
| K11 | `TestWriteVerified`, `TestInfo`, `TestModelMatchesSchema` (also in CI against the downloaded data, job `data` of `ci.yml`); on the VM `TestEveryVerifiedResource` (`VerifiedOn`, `WriteVerified` never without the contract test's write) |
| K12 | `TestResources`, `TestSchemas`, `TestOfferedOptions`, `TestOffered` (also the list shape of option maps), `TestStoredCase` and `TestFieldInfoCase` (a field the firewall stores in lower case: the pattern checks the stored value, `Stored` changes ASCII letters only, `FieldInfo.Case` names it; spec ADR 0020; `FieldInfo.Write` and `FieldInfo.Ordered` reach a consumer), `TestStoredWrite` (the conversions on write of the data, `limits.write`, as PHP's `trim` and `strtolower` make them, before the case; an unknown conversion makes the field `CustomWrite`; spec ADR 0022), `TestNotActive` (a value naming a saved interface assignment not reconfigured yet is `*ErrNotActive` with entry, resource, apply endpoint and the field the apply stores, from `CheckOffered` and joined to a refused `Add`; a value no entry has, or stores the data does not know, stay the plain error), `TestRelationNaming` (Info passes on how a relation names an entry: `Key`, `Prefix`, `Suffix`, a configuration list `Config` without resources, `Cache` as a duration), `TestStagedWithTheFake` (the fake follows `api.staged`: a new assignment is not offered to monit until `Apply`, `ErrNotActive` also on a refused add; a deleted one stays offered until the next `Apply`), `TestRelationAdmits` (a missing field reads as "0", a leading lookahead excludes, `FalsePasses` lets a false value pass), `TestCheckOffered` (a field that accepts only the keys the firewall offers, `limits.offered`, spec ADR 0019: `CheckOffered` reads the template once and refuses an interface or reference the firewall does not offer, naming what it offers, before anything is written; the unit test the same rule for single values and list elements); on the VM `TestResourcesOnTheFirewall` and `TestEveryVerifiedResource` (`stunnel/services` adds with the offered certificate, `tor/general` fills its log levels, complete option lists equal what the firewall offers) |
| K8 | `TestRecordedBehaviour` (unknown keys ignored with "saved", `[]` for an unknown UUID, set creates under an unknown UUID, GET with `Content-Type` rejected, search totals, apply answer), `TestFakeSpeaksHTTP2` |
| K13 | `TestFakeDetected`, `TestFakeOffersByKey` (a relation with a key offers the key with prefix and suffix, not the UUID: an assignment names a gif tunnel by gifif, a loopback as "lo" and its deviceId), `TestFakeSettings`, `TestFakeEntriesLifecycle`, `TestFakeChangedElsewhere` (a change outside the client and a removed entry read back), `TestFakeValidation` (a bad boolean refused by the fake itself, bypassing the client's check; as in OPNsense only the fields a write changes are checked, so a stored value no longer valid does not block another field), `TestFakeNormalizeAndDrop` (the hooks show up as read-back differences), `TestFakeStoresAsTheData` (the fake stores a value converted as the data describes, and the read-back counts only a change the data does not describe), `TestFakeFailApply` (the hook makes an activation fail: the change is saved, the client reports `ErrApply`, a later activation succeeds), `TestFakeFail` (the hook fails a request without doing anything; a later one succeeds), `TestFakeLose` (the hook does a request and loses its answer: `ErrOutcomeUnknown`, the entry exists), `TestFakeRefuse` (the hook refuses a write: a failed write, not an unknown outcome, nothing changed), `TestFakeComputed` (a field a write endpoint fills itself gets another value on each write, as a timestamp), `TestWriteAnswers` (a write endpoint that answers otherwise than "saved" is judged as the data says, a refusal too; an answer the data does not describe is never success), `TestEmptyFilled` (a required field the firewall fills may be left empty; it must read back with a value), `TestAddWithoutID` (an add marked `id-not-returned` answers without the uuid; `Add` returns the new entry's id, found by the search before and after), `TestFakeDynamicOptions` (an option outside the static list is refused only when the data says the list is complete), `TestInfoOverwritten` (a field a write endpoint sets itself is marked in `Info`), `TestInfoUpdatable` (`Info` says when the version has no set operation, so an entry cannot be changed in place), `TestFakeOffersSampled` (a field whose values only the firewall decides offers the values of the contract test's samples), `TestFakeFamilies` (families of one entry list share its entries; a family's add sets its own values and its search lists only those), `TestFakeAllPlugins` (every plugin of the release's composition, at the version the data was built from; `ReleasePlugins` names the same), `TestInfoSample` (the write test's sample reaches a consumer typed as `Get` returns values, compared with `Get` after writing it; a sample of texts only fails, since it would not try the typing), `TestRelationResource` (a relation field names every resource that serves the list it points to, one per type for a family of entries, and the filters an entry must pass; a value PHP reads as false ("" or "0") passes every filter, as in OPNsense; a filter without a Go pattern cannot decide), `TestFakeOffered` (relation fields offer the related list's entries; a reference to a missing entry is refused naming only that field), `TestFakeOfferedFilters`, `TestFakeRows` (a list of objects is stored as its JSON text and shown as objects on get; a member naming no entry is refused), `TestRowsLeftOnSet` (where the set of a list of objects has the gap `rows-left`, `FieldInfo.LeftOnSet` says so for that field only, and `Set` sends the list only when it changed) (a relation offers and accepts only the entries its filters let through), `TestTemplateParam` (the template of a new entry is the get without an id, whatever the id parameter is called; without an optional id the client says there is none), `TestApplyMore` (a resource with further apply actions is activated by its apply endpoint and then by them, in order; a failing one is the activation error), `TestFakeHelpers`, `TestFakeHTTP` (401, 400, 404, set of an unknown UUID creates, toggle, blank template), `TestNestedPaths` |
| K14 | `TestFormat1ReaderToleratesAdditions` (one added key and one unknown value of each open list, with a control that a known format still checks), `TestFormat1ReaderRefusesClosedListValue`, `TestWriteVerified` (unknown step and status) |
| K15 | `TestEveryStatementIsFollowed` (each of the spec's statements with a duty has the spec's words, code that reads the key, and tests that exist; a duty whose words changed fails), `TestNeedsGoWithEveryChange`, `TestNeededValueNotShown`, `TestCertificateInputs`, `TestValueMayChange`, `TestFixedEntries`, `TestFixedInSchemas` (the field that names a fixed entry is `Fixed` in `Schemas` too, without a connection), `TestMembersOfRows` (a list of objects names its members in `FieldInfo.Members`), `TestListReadAsOneObject`, `TestExportPresets`, `TestTemplates`, `TestIssuedKey`, `TestNewEntry`, `TestNotStored`, `TestOuterAndSection`, `TestServiceFollowsItsSwitch`, `TestServiceSwitchedElsewhere`, `TestActivationWithItsOwnAnswer`, `TestApplyOthers` (an activation of another service, `api.apply_others`, runs after the resource's own only while the condition read from the settings it names holds, also for a write of another resource sharing the activation, once per Apply, as does an apply endpoint two pending activations share), `TestWhatAConsumerMustKnow`, `TestJoinedFields`, `TestFilledByTheFirewall`, `TestRelationToFixedEntries`, `TestSearchShowsNoObjects`, `TestRequires`, `TestNeededDefault`; on the VM `TestPeerKeepsItsInstance`, `TestGroupKeepsItsRules`, `TestVirtualIPStaysActive`, `TestRuleset`, `TestRulesetProperty`, `TestIssuedAPIKey`, `TestCertificate`, `TestServerExportPresets`, `TestPortalTemplate`, `TestServiceRuns` |

Error messages, which a provider shows its users, are checked by
`TestErrorMessages`. `TestEveryTestIsDocumented` fails when a test exists
that this page does not name, or the page names one that does not exist.

## How we know a test can fail

A test that cannot fail proves nothing (Q1). Every rule was introduced
with a test that was seen failing first, and every new or changed check is
broken on purpose once: the code under test is changed so the claim
becomes false, the test must go red, then the change is reverted. Examples
from the history: removing either check of the read-only mode (the other
one still holds; with both removed, the fake and the VM report the
writes), removing the container check from `setPath`, letting the
transport log the secret or put the key into an error, accepting a CA that
did not sign the server certificate, a renamed JSON key in the data model.
Commit messages record these checks ("seen failing for ...").

One-off breaks prove a test once; a later refactoring can take its power
away silently. The checks whose loss would hurt most are therefore broken
on every CI run: `internal/mutation` (`TestMutantsAreKilled`, the same
technique as the spec repository's) holds a table of mutants, each one
exact change to the source handed to the compiler with `go test
-overlay`, and the test that must fail for it: the result check of
`Entries.Set` and `Settings.Set`, a failed read-back, the read-back
comparison, the ID match of the existence check, the delete
confirmation, both layers of read-only mode, the certificate pin, the
configured CA replacing the system roots, dot segments in paths, the
path rule for capability data (own controller, command, apply endpoint),
a failed apply call reported as `ErrApply`, values
in `ErrValidation`'s text, the secret rule's type filter, the settings
restore rule of `WriteVerified`, writes never trusting the remembered
existence list, one write at a time by default, and the resolver never
using newer core data. A surviving mutant fails the run; so does an anchor that no longer
matches the code (update the table with the code). A new check of
security or verdict kind gets a row.

A skipped test proves nothing either, and a skip in a green run is easy
to overlook. `tools/ci/skips.sh` reads the `go test -v` output of the unit
and the integration run and fails CI when a test skipped that is not on
the allowlist [`tools/ci/skip-allowlist.txt`](../tools/ci/skip-allowlist.txt),
where each entry names the test and the reason (a subtest of
`TestEveryVerifiedResource` the VM cannot exercise). The list is empty:
no test may skip. Unit tests have no entry. `tools/ci/skips_test.sh` checks the script itself (an unlisted
skip, a nested one, an entry without a reason, a name that is only a
prefix).

`tools/ci/workflows_test.sh` (in CI) fails when a step of `ci.yml` is
bound to a Go version string instead of the matrix flag `once`: from
2026-12-06 to 2026-12-12 the coverage floor, govulncheck, SBOM and fuzzing
ran only for Go "1.27", which the matrix no longer had, and `ci passed`
was green without them (a hand mutation that names a version outside the
matrix fails it).

A release tag is the publication (the Go module proxy serves it at
once), so `tools/ci/tag.sh` tags only a commit of `main` whose `ci passed`
succeeded (a check run, or the commit status of a dispatched run), with a
version newer than every release. `tools/ci/tag_test.sh` runs it against a
local repository as origin and a fake `gh`: a failed check, a commit off
`main`, an older or existing version push no tag (a hand mutation that
skips the check fails it).

The pins on the spec move without a person through
`tools/ci/pinbranch.sh` (`spec-update.yml`; the provider's data job uses
the same script from this module). `tools/ci/pinbranch_test.sh` runs it
against a local repository as origin and a fake `gh`: a new state is
committed by the workflow bot to its own branch, CI started there and a
pull request opened with auto-merge; files computed on an older `main`
(`PIN_BASE`) are not proposed when `main` changed one of them since (the
provider's data job computes them hours before it pins); a running CI waits; a passed one is
merged on the tested commit only when the branch is one commit on `main`
that changes the pinned files only; a failed one runs its failed jobs
once more and is deleted after a second failure; a branch for another
state or another `main` is removed; merged branches are cleaned up; an
unchanged state pins nothing; when `main` holds the newest state
already (`current`, a person pinned by hand), every open proposal is
closed, since it can no longer land and no later proposal would close it
(a no-op `current` fails the test). Two hand mutations (the file check
removed, every failure run again) make it fail.

## The integration test in detail

`TestEveryVerifiedResource` takes every resource the capability data
marks as verified on the VM's version and exercises it through the
public API:

- entry lists with the verified sample: add, get, set with read-back,
  list, delete, and a check that the entry is gone;
- settings the spec's contract test wrote: read, then set one boolean
  field to the other value and back, each with read-back, so a stored
  write is told from an ignored one. If the resource is stored through its
  own code (`custom-save`) and that ignores the field in its current
  state, the next boolean field is tried; each attempt is logged;
- settings the contract test only read: read;
- settings whose read the contract test did not verify on this version
  (a known gap in the answer's shape, or no result): read through the
  client as a subtest `unverified/<id>`; a field that cannot be decoded
  and a read that fails are logged and counted apart (the contract test
  already found these answers different from the data, so they are
  reported, not failed; they are not counted as tested);
- for entry lists, also: `Rows` returns the new entry with the values
  `Get` returns, `Find` with the values sent finds it, and after the
  delete `Get` answers `ErrNotFound` and `Set` is refused with
  `ErrNotFound` instead of creating the entry again (rule 3 of
  design.md, on every verified entry list);
- every apply endpoint that became pending.

It compares every field it sent. The only tolerated difference is one the
data explains with `custom-save` on a field neither the contract test nor
this test chose on purpose; each is logged. Apply endpoints may fail only
if they are listed with series, a reason and a `match` in
[`test/integration/apply-failures.json`](../test/integration/apply-failures.json)
(services that cannot run on the isolated VM: no internet, no hardware),
and only with an answer that contains the `match` text: another failure
of the same endpoint (a client regression in the apply request) fails.
An entry whose apply worked fails the run too, so a stale tolerance
cannot stay; if nobody removes it, the watchdog reports the red runs
after 7 days. A sample that refers to something only the contract
test's instance had (its certificate for `stunnel/services`) is rejected
on the VM; the test then takes what this firewall offers for the rejected
fields (`OfferedOptions`, read from the template of a new entry) and adds
once more, as the contract test picks from what its instance offers. Only
a field for which the VM offers nothing would make it skip.

Only subtests that ran to the end without failing count as tested; a
subtest that skips itself is counted apart, and so is a settings
resource whose changed field the firewall's validation rejected (nothing
was written). The tested count must reach the floor of the series in
[`test/integration/tested-floor.txt`](../test/integration/tested-floor.txt)
(about 95 % of the last full run), so a run that lost verification data
or plugins fails instead of passing with little tested.

A series that has no line in `tested-floor.txt` and is named by no entry
of `apply-failures.json` (a new series, the important case) takes the
floor and the entries of the newest older series that has them; an older
unknown series fails. So a new series is neither red for the VM's known
limits nor tested without a floor (`TestToleranceFiles`, which also runs
without a VM and checks that every entry has a `match`).

`TestOSPFNeighborCycle`, `TestSettingsSetAndRestore` and
`TestRecordedBehaviour` need os-frr. With `OPNSENSE_PLUGINS=all` (CI, and
the commands in CONTRIBUTING.md) a missing os-frr fails them; only a run
that did not ask for every plugin may skip them. Request timeouts are the
client's defaults times `TESTVM_SLOW`, so a slow runner does not look
like a slow firewall. CI sets it from the `slow` output of the spec's test
VM action: the factor the harness stretched its own waits by (1 with KVM,
6 under software emulation).

The read-only test reads every resource; a read that fails in read-only
mode but works without it fails the test (the transport's read list would
be too narrow).

The numbers of each run (tested, only read, rejected, skipped, without a
sample, not verified, tolerated differences, applies) are in the summary
of its `ci.yml` run, job `integration (<release>)`, together with the
release, the plugins that did not install and the `data_id`
([`tools/ci/catalog-ref`](../tools/ci/catalog-ref) names the data state
the last merged run used). They are not copied here, so this file cannot
go stale against them. Every written entry list also passes the `Rows`,
`Find` and after-delete checks. The settings the contract test did not
verify are those whose answer differs inside the root key where the data
marks a gap (on 26.7.9: `kea/dhcpv4`, `kea/dhcpv6`, `firewall/source_nat`,
`stunnel/services`, `ids/settings`, `ipsec/settings`, `dyndns/settings`);
all of them are read and decoded.

A settings object is changed and restored through a boolean field; one
without a boolean field (`firewall/alias`, the plugin authentication
settings) through a URL field, set to an address under `example.com`.
A settings model that is not valid as it is rejects every change for
its other fields: `tor/general` has required log levels whose default
(`notifications`) is not among their options, so they read empty after
installing, unless another test on the same model set them first (which
made the subtest skip on some runs). The test fills such fields with the
option the firewall offers (the field's default if it is offered, else
the first) and sends the change again; they keep that value. A model that
needs fields that are not options (a MAC address, an interface) is not
written by the contract test, so the client only reads it
(`ndproxy/general` on 25.7, `core/initial_setup`). A subtest that still
skips (no boolean or URL field to change, a custom save that ignores
every field tried, nothing offered) fails the skip check.

## Parallel local runs

A full local run (three series, every plugin) on one VM after the other
takes about half an hour, most of it installing plugins: the firmware
runs one installation at a time. `tools/parallel.sh` runs it on several
fresh VMs at once instead (opnsense-api-spec ADR 0016). For each release
it splits the plugins into groups (`test/integration/groups.json`: the
named group `dns-dhcp` with the core, the other plugins over balanced
groups; plugins that need each other always together, including the
file's `together` list: the verified sample of the core's cron jobs runs
an action of os-acme-client, so that plugin is tested with the core),
boots one VM per
group that installs exactly that group's plugins, and one more VM that
installs every plugin together and runs no test (a plugin that does not
install there, or in its group, fails the run). Every plugin is
installed fresh on every run.

Each VM runs the integration tests scoped to its packages
(`OPNSENSE_PACKAGES`; `TestScope`): resources of other packages are left
to the other VMs, a test that needs a package of another group does not
run here (it is left out, not skipped), and a missing plugin of the
group fails as with `OPNSENSE_PLUGINS=all`. Per series, the runner then
checks the VMs together: `TestMergedGroups` adds up what
`TestEveryVerifiedResource` wrote on each VM (`OPNSENSE_SUMMARY`), fails
when a package or resource was tested on two VMs or the core on none,
and applies the floor of `tested-floor.txt` to the sum; the skip check
reads every VM's log; the coverage floor applies to the merged profile.
CI does not use this: it keeps one VM per release with every plugin.

Measured on 2026-11-26 (24 cores, KVM, 25.7.11, 26.1.11, 26.7.10): 527 s
with 12 VMs against 1870 s for one VM per release in a row; every test
and subtest had the same outcome as in the serial run (tested 223, 230,
234 against 223, 230, 233: `tor/general`, then on the skip allowlist
as "not valid in its default state on some runs", passed once more).

## Coverage

Coverage is measured with `-coverpkg=./...`, so code counts wherever a
test reaches it. `tools/ci/coverage.sh` writes a table per package to the
CI summary and an HTML report as the artifact `coverage-unit`
(`coverage-integration-<release>` for the VM runs). It fails when a total
drops below its floor in `tools/ci/coverage-floor.txt`.

The floors are in [`tools/ci/coverage-floor.txt`](../tools/ci/coverage-floor.txt);
each CI run writes the measured values to its summary. Two kinds:

- **unit**: deterministic, a hard floor 1 point below the lowest
  measurement, checked on every run (push, pull request, spec pin).
- **integration** (per release, alone; includes the read-only test): it
  depends on what the VM does (retries, plugins that installed), so it is
  reported on every run but checked only on a push to `main`, with a floor
  3 points below the lowest measurement. A pull request, a Dependabot
  update and the spec pin never fail on it.

### Every exported method on a real firewall

The integration percentage cannot get near the unit one, and should not
have to: most code the VM does not reach handles failures a healthy
firewall does not produce (broken answers, lost connections, refused
writes), which the fake firewall of the unit tests produces on purpose.
A higher floor would not add tests. What a percentage cannot show is a
public method that a consumer calls on a firewall but that only ever met
the fake (until 2026-11-27: `Check`, `Info`, `WriteVerified`,
`VerifiedOn`, `GetRaw`, `Settings.Apply`, `Resources`, `Schemas`).
So [`tools/ci/api-reached.sh`](../tools/ci/api-reached.sh) fails when an
exported function or method of package `opnsense` did not run in the
integration profile of a release (CI per release, `tools/parallel.sh` on
the merged profile). It is deterministic, so it is enforced on every run.
Not counted: `Error`, `Unwrap`, `Is`, `String` (formatting of errors and
values the unit tests check) and the subpackage `capability`. Each call
the integration test makes for it checks something:

- `Check` lets through every value the firewall then accepted (a plan-time
  check that refuses what OPNsense accepts would block a valid plan);
- `Info().VerifiedOn()` names the release of the record the test uses,
  and `WriteVerified()` is never true where the contract test did not
  write;
- `GetRaw` holds every value `Get` decoded, at its path;
- `OfferedOptions` offers exactly the option list the data calls complete
  (`FieldInfo.StaticOptions`), for every such field of every tested
  resource; a difference means the client would refuse a value the
  firewall accepts or send one it rejects;
- `Settings.Apply` with nothing pending is sent and succeeds;
- `Resources()` lists only what binds, as `Entries`/`Settings` describe
  it, and `Schemas()` describes each of them (`TestResourcesOnTheFirewall`);
- the relation filters of the data agree with what the firewall offers for
  a field that takes only offered keys: no entry `Relation.Admits`
  excludes is offered, and every entry it admits is offered; for every
  decided entry Admits agrees with the filters one by one
  (`RelationFilter.Match`) (`TestRelationFilters`; Firewall aliases exist on every firewall, so it
  always has entries to decide). Counted as not decided, by reason, in
  the log: filters without a Go form, the assignments (their answer shows
  type6 where the configuration keeps the legacy ipaddrv6), resources
  without a search (the gateways), and an admitted entry the model
  computes (an interface's network alias, no UUID) that the offering field
  does not show yet: it reads the related model from a cache file renewed
  when that model is saved or the filter reloaded;
- a value a test picks itself, when the sample is refused, is never the
  LAN assignment or a device that has an assignment (`connection`): the
  test would cut itself off or take the package proxy's route.

Coverage says which code ran, not whether its result was checked; the
claims and the deliberate breaks above are what make the tests count.
Code not reached by unit tests is mostly string formatting
(`Match.String`) and a JSON marshaller nothing calls on the client side.

## What is not tested

- Entry lists without a verified sample (46 to 53 per series) are only
  read in the integration test, not written: the spec's contract test
  found no value the firewall accepted for them (they need other objects,
  certificates or hardware first).
- Only the newest release of each series runs on a VM. Older releases
  rely on the data, the resolver tests and read-back at run time.
- Option lists that OPNsense fills at run time (interfaces, certificates)
  are not checked before sending; the firewall's validation reports them
  (a consumer can read them with `OfferedOptions`).
- A plugin that does not install on the test VM is a warning, not a
  failure, for `TestEveryVerifiedResource`: its resources are not tested
  in that run (the floor in `tested-floor.txt` still applies), the run
  summary names it, and its complete firmware log is kept as the artifact
  `logs-<release>`. The tests that need os-frr fail (see above), and the job
  `plugins` fails on every branch, so a green run means every plugin's
  resources ran and new data is pinned in `tools/ci/catalog-ref` only
  after such a run. The harness tries a plugin a second time when the
  firmware job ends without it, and says so in the log. (Cases so far:
  2026-11-17, 25.7.11, two plugins; 2026-12-23, 26.7.11, os-shadowsocks;
  the next run installed all each time.)
- Business editions are not tested (no public images).

## Running the tests

[CONTRIBUTING.md](../CONTRIBUTING.md) has the commands for unit tests,
coverage and the integration run on a throwaway VM.
