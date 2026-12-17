# Design

How the client works inside, and the rules it follows. Why it is built
this way: [ADR 0001](adr/0001-data-driven-client.md) and
[ADR 0002](adr/0002-operation-without-maintenance.md). What it does for a
caller: the [README](../README.md#behaviour).

## Layers

| Package | Job | Knows about |
|---|---|---|
| `opnsense/capability` | load and check the capability data; resolve an installed package to the fragment that describes it; encode, decode and check values | the data format only; no network. Usable on its own |
| `opnsense` | detect the firewall; settings and entry operations; read-back; apply; errors | the data (through `capability`) and the API conventions |
| `internal/transport` | HTTPS (HTTP/2) with verified TLS, authentication, no redirects, retries of reads only (GET and the fixed search POST, with backoff), HTTP status to error, `ErrOutcomeUnknown` for a change whose answer was lost, the read list of read-only mode | nothing about OPNsense resources |

Everything a new OPNsense version changes is data. The code holds only
the API's conventions (how a list is searched, how "saved" and
validation errors look, how an apply reports success), which have been
stable across all supported series.

## Creating a client

`New`:

1. Loads the data from `Config.Capabilities` or `Config.CapabilityDir`.
   The directory is opened with `os.OpenRoot`, so a symbolic link cannot
   lead outside it; file count and size are limited (`MaxPackages`,
   `MaxTotal`); the data is checked for internal consistency.
2. Builds the transport. `Config.HTTPClient` and TLS settings together are
   refused, so a certificate pin cannot be dropped by accident.
3. Detects the firewall: the core version and the installed packages from
   the firmware API. If the key may not read the plugin list, only a
   missing firmware privilege lets it continue with the core alone, and
   `ErrNotAvailable.PluginsUnknown` says so later.
4. Resolves each package to a fragment (rule 9 below). Notes and warnings
   go to `Instance()`; `UnknownVersion: Refuse` turns them into errors.
5. In read-only mode, gives the transport its own list of readable paths
   (rule 10).

## A write, step by step

`Entries.Add` and `Set`, `Settings.Set`:

1. `writable`: refuse in read-only mode, or if the package is read-only
   (older than the data).
2. `op`: the operation exists for this resource kind and fragment
   (`ErrWrongKind`, `ErrNoOperation`).
3. `encode`: every field exists in this fragment, the value has the right
   type and, for a complete option list, an allowed value; fields the
   firewall sets (`server_set`), the endpoint sets (`forced`,
   `computed`) or does not store (`volatile`) are refused. Nothing has
   been sent when any of this fails.
4. Take the write lock: by default one change or apply at a time per
   client (rule 12); with `Config.ParallelWrites` one writer per model.
   Waiting for the lock ends with the context.
5. For `Set` of an entry: confirm the entry exists (rule 3), and `complete`
   the change with what the operation wants every time (`needs`: the stored
   value of other fields; `sends`).
6. `request` puts id and object where the operation wants them (path, body,
   one or two keys, joined fields), then POST; `result` maps the answer (`saved`,
   validation messages to `ErrValidation`, anything else to
   `ErrUnexpectedAnswer`).
7. Mark the resource's apply endpoint pending. If the POST reached the
   firewall but its answer was lost, unreadable or HTTP 5xx, the endpoint
   is marked pending as well and the error matches `ErrOutcomeUnknown`:
   the change may be saved.
8. `readBack`: read the object and compare every sent field; lists as
   sets. Differences become `ErrNotApplied`, each with the cause the data
   gives (`custom-write`, `custom-save`, `transformed`) or none.
9. Release the lock, then `finish`: with `AutoApply`, apply after the
   read-back; both results are returned. The apply takes the lock again;
   with `ParallelWrites` it holds only its endpoint's lock, so other
   changes do not wait for an apply that takes minutes.

The pending list lives only in the `Client`. `Entries.Apply` and
`Settings.Apply` call their endpoint unconditionally, so a later process
can activate what an earlier one saved; `Client.Apply` calls the pending
endpoints. `Check` runs steps 2 and 3 without sending and joins step 1's
refusal, so values are checked in read-only mode too; `Info` describes a
resource from the data as copies (field kinds, write-only, server-set,
runtime-required, `shared_with`, verification). Error texts name fields,
never values: OPNsense marks few secrets as such.

Reads (`Get`, `Rows`, `Find`) decode the firewall's shapes into `Values`
and return the decodable fields together with `ErrDecode` when one field
has an unexpected shape. `List`, `Rows` and `Find` make one search
request: OPNsense's `searchBase` returns every field of every entry,
flattened to dotted keys, with the stored value under the field's name and
a display text under `%name`; the client decodes the stored values and
ignores the display texts. `Find` encodes the values it looks for as a
write would and compares wire values (`SameWire`, lists as sets), so it
matches what `Add` with the same values stores. Where a controller's own
search shows fewer columns, `Find` reads that entry to compare the missing
fields; it never treats a missing column as a match. The search shows the
stored value, get sometimes another form; the data says where: fields
the add or set operation marks `transformed` (os-nginx error page content:
the search shows the stored base64, get the decoded value) and fields with
the gap `custom-read-shape` whose read shape is a string (`JsonAuditField`:
the search shows the JSON, get `""`). Those are left out of `Rows` and
compared through get by `Find` (transformed ones are refused: they cannot
be compared). Option and relation fields (read shape `select`) render the
stored value as a map and stay. `TestEveryVerifiedResource` compares
`Rows` with `Get` on every verified entry list, so a new difference shows
up there.

## Rules

Each rule comes from OPNsense behaviour measured on a test VM, and each
has a unit test against the fake firewall that fails when the rule is
removed.

1. **Nothing is sent that the resolved version does not have.** OPNsense
   answers `"saved"` for unknown keys, nested ones included, and ignores
   them.
2. **Every `Add` and `Set` is read back and compared** with the value as
   the data says the firewall stores it (`limits.write`, `limits.case`),
   lists as sets unless ordered. This also covers versions the data has
   only assumed. A difference is always an error; where the data explains it (`custom-write` on the
   field, `custom-save` on the resource) the error says so. Example: an
   interface assignment drops `dhcp6_request_dns` unless the IPv6 type is
   DHCPv6, because OPNsense stores interface entries through its own
   `toLegacy` code.
3. **Existence is checked before `Set` and `Toggle`, after `Delete`, and
   on `Get`.** For an unknown ID, `set` creates a new entry under that ID.
   `get` answers an unknown ID with `[]` in most controllers, but with a
   blank template (partial or complete) in some (os-nginx). The client
   measures which kind a controller is, once per entry list and client,
   by reading an ID no entry has (the nil UUID): `[]` means an object in
   a get answer is an entry, so one GET decides; a template, or an error,
   leaves the decision to the search, which lists every entry. A failed
   measurement is repeated next time, not remembered. Without a search
   operation, get decides. Cost: one GET per check instead of a search of
   the whole list (`Set` and `Delete` on a list of 1,000 entries no longer
   transfer the list each time). Where the search decides, `Get` reuses
   the IDs of the last search for `Config.ExistsCacheTTL` (default 30
   seconds, about one plan), so a refresh of N entries makes one search,
   not N. Only a listed ID is taken from it; writes always search afresh,
   so a remembered list can never make `Set` recreate an entry deleted
   elsewhere. The cost: `Get` may show an entry deleted by someone else
   within that time.
4. **Fields set by the firewall or the endpoint are refused** before
   sending: `server_set` fields, and the `forced` and `computed` fields of
   the operation (bind domain types, the traffic shaper's pipe number,
   unbound's forward type).
5. **Required fields and option lists of field subclasses are not checked
   locally.** Controllers fill some required fields, and subclasses such
   as `ServiceField` add options at run time. Only the core
   `OptionField`'s list is treated as complete. The firewall's validation
   reports the rest; `OfferedOptions` reads the options it offers at that
   moment (the selection map of the settings, or of a new entry's
   template), for a consumer that wants to pick or check a reference.
   For fields the data marks `limits.offered` (the spec's ADR 0019),
   `CheckOffered` does that check: one read, then each value against the
   offered keys. It is a separate call, not part of `Add`/`Set`, because it
   costs a request and the firewall checks the same on write.
6. **Answer shapes.** Option maps with keys `0..n` arrive as JSON lists;
   a model without fields as `[]`; apply success as `"status": "ok"` or
   `"result": "ok"`, or the values the data names (`done`); the switch and the
   status of the service correct that answer in both directions (`service.go`); some deletes answer
   nothing (`result-not-returned` in the data), then the existence check
   (rule 3) decides. A search may return more rows than its total (26.1's
   `firewall/d_nat` adds two uncounted anti-lockout rules), but never
   fewer (`ErrIncompleteList`).
7. **Entry IDs are not always UUIDs** (`wan`, `bogons`, hashes). Only
   path-safe characters are accepted, so no input can leave the API path.
8. **GET requests carry no body and no `Content-Type`** (HTTP 400
   otherwise); only they are retried. Redirects are refused.
9. **Resolution order for packages**: the exact combination; the same
   version seen on other frameworks with one identical fragment (a note);
   the nearest older core of the series (a note); for a version the data
   has never seen, the data of the nearest older known version of the
   series (a warning). Never newer data than the installed version: a
   package older than all data of its series uses the oldest data
   read-only (`ErrReadOnly`). A core version not in the data uses another
   hotfix revision of the same release, else the nearest older core of
   the series; a core older than the data of its series is read-only too.
   A series newer than the data is read with the newest data and every
   package is read-only (`ResolveNewerSeries`); a series change can change
   the framework, so nothing is written on a guess. An older series, or
   any unknown series with `Refuse`, fails `New` (`ErrSeriesNotInData`).
   Versions are ordered by `CompareVersions`, the same function as in
   opnsense-api-spec, tested against the same published table
   (`version-order.json`).
10. **Read-only mode** (`Config.ReadOnly`): two independent checks. The
    API methods refuse every change with `ErrReadOnly` before anything is
    built; the transport refuses every POST except `Search`, whose body is
    fixed and whose path must name a search (all 229 search operations in
    the data do), and every GET or search outside its own read list: the
    two firmware paths detection needs, then the get and search operations
    of the resolved data and `ReadOnlyAllow`. `Call` is limited the same
    way, by its own check.
11. **Read-back exceptions**: `write_only` fields are not compared (`get`
    returns them empty; from 26.1.8 a raw search answer has the stored
    value, which `Rows` leaves out); volatile fields are refused before sending (never stored);
    transformed fields only must not come back empty. `Toggle` reads the
    entry again and fails if `enabled` did not change.
12. **One write at a time by default.** OPNsense's standard save actions
    lock `config.xml`, but plugins with their own save code, and a
    reconfigure that reads the configuration while another model is
    saved, have not been shown safe on a real firewall; prior art
    (browningluke's opnsense-go) serialises every write and reconfigure
    after reports of lost writes. So a `Client` runs one change or apply
    at a time unless `Config.ParallelWrites` is set; reads never wait.
    This stays the default until an integration test on the VM shows
    parallel adds and sets on several models, one with its own save code,
    with an apply of a third model running, all read back intact.

## Apply in a provider

Saving and activating are separate in OPNsense: a write changes the
stored configuration, an apply (`reconfigure`) makes a service use it,
often by restarting it. Recommendations for an OpenTofu provider:

- Do not use `AutoApply` for resources that come in numbers: 50 Unbound
  host overrides would restart Unbound 50 times.
- Use one `Client` per provider instance; its pending list collects the
  apply endpoint of every change (`Client.Pending`). Apply once per
  service after its last change, not after every resource; apply earlier
  only where a later step needs the change active.
- The framework has no "end of apply" hook. A workable pattern is an
  explicit apply resource per service (for example `opnsense_apply` with
  the service's endpoint), which depends on all resources of that service,
  so it runs once after them and is replaced when any of them changes.
- If a run stops between save and apply, the next run starts with an
  empty pending list. `Entries.Apply` and `Settings.Apply` call their
  endpoint unconditionally for this reason: the apply resource of the next
  run activates what the failed run saved.
- An `ErrApply` or an HTTP 500 from an apply leaves the configuration
  saved but maybe inactive; report it on the apply resource, not on the
  resources whose writes were read back correctly.

## Adding or changing a rule

1. Reproduce the behaviour on the throwaway VM with raw calls
   (`test/integration/recorded_test.go` shows how; it bypasses the client
   so the client's own checks cannot hide what OPNsense does). Find the
   cause in the OPNsense source.
2. If the cause can be derived from the source, the rule belongs in the
   spec repository's derivation, and the client reads it from the data.
   Prefer this: it keeps working for plugins nobody has looked at. A rule
   in the client is only for conventions of the API itself.
3. Teach the fake firewall (`opnsense/fake_test.go`) the behaviour and
   write a test that fails without the rule. Remove the rule once and
   watch the test fail.
4. Run the integration test on all supported series (see
   [CONTRIBUTING.md](../CONTRIBUTING.md)).
5. Add the rule here and, if a caller sees it, to the README's behaviour
   table.

## Tests

What is tested, how, and what is not: [testing.md](testing.md).
