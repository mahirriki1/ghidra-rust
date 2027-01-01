# Headless analysis API

Use `ghidra-rust-headless` to analyze a binary or checkpoint a project without
a desktop window or OpenGL context. The native archives include the console
binary. Install a fresh archive to update it. The in-app updater replaces the
desktop executable only.

## Start a session

```sh
cargo build --release --locked
printf '%s\n' '{"api_version":1,"id":1,"command":{"kind":"info"}}' |
  target/release/ghidra-rust-headless --binary ./program
```

On Windows, run `ghidra-rust-headless.exe`. Use `--help` for the complete
startup syntax.

| Startup option | Purpose |
| --- | --- |
| `--binary PATH` | Analyze a binary, or provide the matching image for an external project |
| `--inspect` | With `--binary PATH` alone, write one format report and exit |
| `--slice INDEX` | Select a zero-based slice from a universal Mach-O file |
| `--raw CPU --entry ADDRESS --region "..."` | Supply an explicit firmware map, repeating `--region` for additional regions |
| `--project PATH` | Reopen a project. Embedded projects supply their own image and reject `--binary`. |
| `--output-project PATH` | Allow commands to save a checkpoint at this path |
| `--listing-edits` | Also accept [version 2 listing commands](headless-listing.md) |
| `--no-debug-info` | Open without reading debug info or any companion file |
| `--use-debug-info` | Re-enable debug info for a saved project and clear its saved per-function skips |
| `--debug-info PATH` | Select a local PE PDB or Mach-O dSYM companion file. Saved paths never select one. |
| `--allow-debug-type-imports` | Enable API v2 for explicitly reviewed debug type imports into the current session |

A session belongs to one verified image. Start a new process to change it.
Project source hints never select a file automatically.

## Format inspection and loader options

`--inspect` is a one-shot worker operation. Its success output is one
JSON document with `sha256`, `file_len` and `details`. The digest and
length refer to the entire input. The desktop and Rust host separately
verify the worker's identity, file length and SHA-256 before returning
the report.

```sh
ghidra-rust-headless --binary universal.macho --inspect
ghidra-rust-headless --binary universal.macho --slice 1
ghidra-rust-headless --binary Readings.class --inspect
ghidra-rust-headless --binary Readings.dll --inspect
ghidra-rust-headless --binary flash.bin --raw arm --entry 0x08000000 \
  --region "thumb flash 0x100 0x08000000 0x1000" \
  --region "data ram 0x1100 0x20000000 0x20 0x2000"
```

| `details.kind` | Fields and interpretation |
| --- | --- |
| `ordinary` | No special inventory. Native analysis may still reject the image. |
| `universal` | `wide` identifies a 64-bit table. Each `slices` element has a CPU, subtype, file offset, size and alignment exponent. |
| `managed` | `inventory` contains runtime, module, version and methods. Each backed method has an absolute code file offset, length, stack limit, instructions and handlers. |

Managed method offsets and branch targets are byte offsets relative to
the method's first opcode. A JVM switch lists its default target first.
JVM `keys` correspond to `targets` after that default. CIL uses the next
instruction as its default and pairs each zero-based key with one target.
Each handler protects a half-open interval `[start, end)`. Its `kind` is
`catch`, `catch_all`, `filter`, `finally` or `fault`. JVM entries supply a
handler start only. CIL also supplies an exclusive `handler_end`. A typed
catch retains its class index or token, and filters retain a code offset.
A reference string names a field or method declaration. Its numeric
operand preserves the pool index or token.
Method IDs are one-based JVM ordinals or .NET MethodDef tokens. A method
without a body has a null `file_offset`. Inspection cannot start a managed
analysis session or write a project.

With `--slice` or `--raw`, send the ordinary JSON session commands below.
The firmware row format is
`KIND NAME FILE_OFFSET ADDRESS FILE_SIZE [MEMORY_SIZE]`. Consult
[processor keys and mapping rules](architectures.md#raw-firmware).
Reopening a project uses its saved loader. Pass the original full input
to `--binary` for external projects and omit all loader options on reopen.
A Rust caller can set `Options::loader` with `Loader::raw` or the
selection returned by `headless::inspect(path, worker)?.slice(index)`.

## Framing and commands

Send one UTF-8 JSON request per stdin line. Use `api_version: 1` for the
read-only interface. Hosts can also enable [API v2](#versions-and-schema).
Request IDs are strictly increasing, nonzero unsigned 64-bit integers
across both versions in a session. Addresses are
unsigned JSON integers in decimal. Preserve 64-bit values exactly, including
when using JavaScript clients.

Every integer in a request (`api_version`, `id`, addresses, lengths, `limit`,
`start`, array elements such as `bytes` and `mask`) must be spelled as plain
decimal digits within the field's bounds. Write `1`, not `1.0` or `1e0`: the
server rejects a fraction or exponent with `invalid_request` even when its
value is a whole number, and an ID spelled that way is not read, so its reply
has `"id": null`. Optional fields that already accept `null`, such as
`limit`, still do.

Every request line gets one terminal reply with either `result` or `error`.
Errors have a snake-case `code` and a bounded `message`. A rejected request
consumes its ID if that ID is new and increasing. A missing, zero, unreadable,
or non-increasing ID gives `"id": null`. Command errors are reported in JSON.
Startup and transport failures return a failing process exit status.

| Command kind | Fields | Result |
| --- | --- | --- |
| `info` | — | Verified image metadata, debug setting and status, known functions, unapplied saved signatures and memory type warnings |
| `annotations` | — | Session annotations, local renames and signatures. Version 5 adds separate pre, post and plate comments and analyst markings. Version 6 adds function notes and per-note colors. Version 7 adds reviewed regions and analyst references, separate from computed xrefs. |
| `function` | `address`, optional `refresh` (false) | Listing/CFG, pseudocode, mappings, semantic data, origins, cache status |
| `discover` | — | One bounded discovery step, committed snapshot, and `complete` |
| `strings` | `minimum_length` | ASCII and printable-ASCII UTF-16 results in the image’s byte order, with truncation status |
| `crypto` | — | Constant matches and truncation status |
| `bytes` | `address`, `length` | Up to 64 KiB of mapped bytes, including zero fill |
| `linkage` | `cursor`, optional `digest` | Validated imports/exports page and summary |
| `save_project` | optional `embed_binary` (true) | Atomic checkpoint and stored function count |
| `hello` | — | Supported API versions, command kinds, limits, and whether checkpoints are configured |
| `functions` | optional `start` (0), `limit` | Inventory functions at or after `start`, with origin |
| `symbols` | optional `cursor`, `limit` | Functions, labels, exports and import locations by address |
| `xrefs` | `address`, `direction` (`to` or `from`), optional `cursor`, `limit` | Calls, reads, writes, address-taking references and defined pointer slots |
| `search_memory` | `pattern`, optional `match_case` (false), `cursor`, `limit` | Mapped-byte matches and whether the bounded scan completed |
| `search_text` | `query`, optional `match_case` (false), `sources` (all), `cursor`, `limit` | Matches in names, imports, exports, labels, comments and scanned strings |
| `listing` | `address`, `length`, optional `rank` (`section`), `limit` | Program-listing rows that start in the range |
| `data` | `address` | Section, saved type definition if present, candidate data item, exact function entry, and reference counts |
| `debug_info` | optional `start` (0), `limit` | Active source, status, number of candidate prototypes and PDB names by entry |
| `debug_types` | `source`, optional `selected`, `cursor`, `limit` | Read a page of the debug type import review |
| `import_debug_types` (v2 only) | `token` | Apply the completed review once in an opted-in session |

In a session started with `--output-project PATH`, send these lines after
`info`. Replace `4198400` with a function entry from that reply.

```json
{"api_version":1,"id":2,"command":{"kind":"function","address":4198400}}
{"api_version":1,"id":3,"command":{"kind":"save_project","embed_binary":true}}
```

- **Function** reports `graph_origin` and `decompiled_origin` as `computed`
  or `saved`. `cache_hit` means both components were available and may have
  saved provenance. Use `refresh: true` to recompute both. Checkpoints retain
  existing annotations and track the last requested function. Opening and
  saving without a function request preserves the previous selection.
  In `view.calls`, `target` is the decoded direct destination. An optional
  `inferred` object supplies a candidate `target` and nullable `pointer_slot`.
  On x86-64 PE and ELF this hint can span agreeing paths across blocks.
  It leaves the direct destination null and adds no `call` row to `xrefs`.
- **Discover** runs one step per call. Repeat until `complete` is true and
  check the snapshot for partial, failed, and capped work. Completion means
  the queue and scans are exhausted. An explicit run starts fresh from a
  reopened project.
- **Linkage** starts at cursor 0 without a digest. Pass each response's
  `next` cursor and summary digest until `next` is null. Start at 0 to
  restart a failed or unfinished fetch.

## Read-only queries

These commands only read the session. A reply holds at most 1,024 records
(`limits.page_records` in `hello`), and `limit` can lower that from 1.
Requests without a worker follow the rules in
[Limits and lifecycle](#limits-and-lifecycle); `hello`, `functions` and
`xrefs` read retained controller data and work without one.

```json
{"api_version":1,"id":4,"command":{"kind":"hello"}}
{"api_version":1,"id":5,"command":{"kind":"functions","start":0,"limit":100}}
{"api_version":1,"id":6,"command":{"kind":"xrefs","address":4198400,"direction":"to"}}
{"api_version":1,"id":7,"command":{"kind":"search_memory","pattern":{"kind":"hex","bytes":[85,0,137],"mask":[255,0,255]}}}
{"api_version":1,"id":8,"command":{"kind":"search_text","query":"main","sources":["names","labels"]}}
{"api_version":1,"id":9,"command":{"kind":"listing","address":4198400,"length":256}}
{"api_version":1,"id":10,"command":{"kind":"data","address":4210688}}
{"api_version":1,"id":11,"command":{"kind":"symbols","cursor":"3-0123456789abcdef"}}
```

The last line continues a `symbols` query with a previous page's `next`;
the value shown only illustrates the form.

- **Paging.** Paging differs by command:
  - `symbols`, `xrefs`, `search_memory` and `search_text` return `next` as
    an opaque string of at most 64 bytes (`limits.continuation_bytes`).
    Send it back as `cursor` with the same query inputs until `next` is
    null; `limit` may change between pages. A continuation is valid only in
    the session that issued it, for the same query kind, the same inputs and
    the current result. Anything else fails with `invalid_request`; start
    again without `cursor`. `offset` is the index of a page's first record,
    and `total` counts every record of the result.
  - `functions` pages by address: pass `next` as the following inclusive
    `start` until it is null.
  - `listing` pages by a three-field position (see **Listing** below).
  - `data` answers one address. Its result has no `next`, and the request
    takes no `cursor`.
  - The older `linkage` command keeps its numeric `cursor` and optional
    `digest` (see above).
- **Origin.** Function rows in `functions`, `symbols`, `listing`, `data`
  and `search_text` carry `origin`. A row is `saved` when a reopened
  project supplied that exact address and name. With a compatible saved
  analysis cache that is every inventory row. When the cache was rebuilt
  (for example after an engine change), the inventory comes from the
  worker, and only the entries renamed by a preserved project label are
  `saved`: the label is project-supplied even though the analysis is not,
  including a label spelled like the loader's name. Comments and labels on
  other addresses do not make a row `saved`. A `saved` row stays `saved`
  for the whole session, because discovery is seeded from those rows. Rows
  that discovery adds or renames are `computed`. If the controller cannot
  reserve memory for this bookkeeping, it reports every function row of
  the session as `saved` rather than claim computed results.
- **Functions** list the controller's inventory.
- **Symbols** merge inventory functions, labels, exports with an address,
  and every verified import stub and slot, ordered by address. `raw` is the
  exact original symbol where known, and `display` a demangled name for
  display only. Only function rows carry `origin`. `truncated` means a
  source table hit its bounds. An inventory change invalidates a
  continuation.
- **Xrefs** combine discovery evidence and defined pointer slots. `to`
  returns calls and pointers targeting `address` and data evidence that
  starts exactly there. `from` returns calls and data evidence decoded in
  the function entered at `address`, or a pointer stored at that exact slot.
  `evidence` describes discovery only. It is `none` before discovery,
  `saved` while the index retains project-supplied evidence and `computed`
  for live results. `partial` means some analysis was bounded or incomplete.
  A continuation belongs to its `address`, `direction` and committed evidence.
  A listing edit or publication of a discovery snapshot invalidates earlier
  continuations. That includes calls after completion and failed steps that
  republish evidence. A `discover` refused as `cancelled` publishes nothing
  and leaves them valid.
- **Memory search** takes a `hex` pattern (`bytes` with a `mask` of 0 or 255
  per byte and at least one fixed byte), or text with `ascii`, `utf16_le`
  or `utf16_be` encoding, up to 256 encoded bytes. `match_case` folds ASCII letters
  only and is ignored for hex. A first page runs the whole bounded scan of
  mapped, file-backed bytes, at most 10,000 hits. Its continuations page
  that run only and need the same pattern; a later first page starts a new
  run, and the older run's continuations then fail. `state` is `partial`
  when a scan or hit limit stopped it.
- **Text search** matches a 1–256 byte literal in the selected `sources`:
  `names` (inventory and symbol names), `imports`, `exports`, `labels`,
  `comments` and `strings`. Strings are searched only after a `strings`
  command or from a project that saved them; `sources.strings` reports
  `unavailable` otherwise. `origin` is `saved` for project-supplied names
  (see **Origin**) and strings, and `computed` otherwise. `variants` lists every spelling
  that matched; `field` names the one that `range` (UTF-8 bytes), the
  bounded `snippet` and `origin` describe: the last match in inventory,
  raw, display order. A first page runs the search; its continuations need
  the same query and unchanged sources. A new first page, a `strings` scan
  or a discovery step that changes the inventory invalidates them.
  Each comment hit identifies its kind in `comment_kind`. Possible values are
  `end_of_line`, `pre`, `post`, `plate` and `function`. This also covers
  hits from projects saved before pre comments existed. A comment
  `snippet` is display-only: invisible format and bidi characters appear
  as spaces, while `range` indexes the original comment, which
  `annotations` returns exactly.
- **Listing** returns rows that start in `[address, address + length)`,
  with `length` up to 64 KiB. A row's exclusive `end` can extend past the
  requested range. Rows sharing an address are ordered by `rank` as
  `section`, `function`, then `body`. Body rows have kind `instruction`,
  `undefined`, `zero_fill`, `pending`, `data`, or `typed`. Instructions come
  from views the page loads or the worker's verified manual disassembly.
  An instruction's `function` is null when it has no function owner. A
  removed entry cannot be requested as a function. One worker request loads up to 32
  functions, starting with the function entered at or before `address`
  and then entries inside the range. The listing leaves unclassified
  file bytes `undefined` without attempting linear disassembly. A
  function body that this page did not load ends a non-empty page, so the
  next page loads it; as a first row it is returned as `pending`. `next` is
  the next position to query: copy `next.address`, `next.rank` and
  `next.length` into the following request's `address`, `rank` and
  `length`, with any legal `limit`, until `next` is null. Every page then
  reports the same exclusive `end`, every row starts inside the original
  range, and rows sharing an address progress in section, function, body
  order. Pages are not snapshots: each page resolves bodies with the
  function views it selects. Where function views overlap, an instruction's
  owning `function` can therefore differ at a page boundary, and
  concatenated pages need not equal one larger page. Function headers carry `origin`;
  string `data` rows carry `origin` (`saved` until this session's `strings`
  command). The page's `evidence` tracks reference evidence independently
  of saved types. A `typed` row takes precedence over overlapping candidate
  `data` rows.
- **Data** reports the section holding `address` and includes `definition`
  when a saved memory object covers that byte. The separate `item` field
  reports any candidate covering the byte, including up to 64 KiB of that
  candidate's bytes. Candidates include import slots, pointer-table witnesses
  and scanned strings. A definition and a candidate can overlap and have
  different bounds. With neither present, `definition` is absent and `item`
  is null. The reply also includes the function entered exactly at `address`
  with its `origin`, and the reference counts.

## Saved types

Open a `.grproj` with `--project` to reuse its listing edits, memory
definitions and decompiler variable types. `save_project` preserves all
three. API v1 has no listing or type editing command. Use the desktop or
opt in to [version 2 listing edits](headless-listing.md). The `annotations` command returns the
session annotations only. Applying types leaves the input bytes unchanged.

### Review and import debug types

Choose the image and optional companion when starting the process. A PE
PDB requires explicit `--debug-info PATH` and a matching CodeView GUID and
age. The worker never follows an embedded PDB path. For a dSYM, pass its
file under `Contents/Resources/DWARF`. An automatic dSYM is also possible
for [supported Mach-O images](analysis.md#mach-o-companions).

```json
{"api_version":1,"id":1,"command":{"kind":"hello"}}
{"api_version":1,"id":2,"command":{"kind":"debug_info","limit":50}}
{"api_version":1,"id":3,"command":{"kind":"debug_types","source":"companion","limit":100}}
```

`debug_info` reports the active format, indexing status, prototype count
and a page of PDB aliases at known function entries. For another page,
use its numeric `next` as `start`. Companion metadata contains the file's
SHA-256, UUID or canonical GUID in `uuid` and `pdb_age` for a PDB. Paths
are excluded. A rejected companion can leave embedded DWARF available.
Check `info.warnings` for rejection or partial indexing.

For `debug_types` choose `embedded` for in-image DWARF or `companion` for
a verified PDB or dSYM. The first page reports diagnostics. Every row
includes an incoming ID and definition, its source, a proposed project
ID and name, the conflict decision and whether it is a dependency.
Definitions refer to IDs in the incoming catalog. An empty or omitted
`selected` requests the whole catalog. To narrow the review, start again
with up to 2,048 distinct positive incoming IDs in increasing order.
Required dependencies come along. Each new review replaces the previous
one. Follow the opaque `next` as `cursor` with the same version, `source`
and `selected` until `next` is null. Both queries accept a `limit` from 1
to 1,024. The default is 1,024.

Enum definitions use `size` in bytes and a `signed` flag. Each enumerator
uses the project's signed 64-bit `value` field. For an unsigned eight-byte
enum, interpret the bit pattern as unsigned. For example, `-1` represents
`18446744073709551615` for that base.

To apply a selection, the host must start the process with
`--allow-debug-type-imports`. Check that `hello.api_versions.maximum` is
at least 2. Start a v2 preview. Inspect every page, then use the final
`token` if `changes` is positive. Replace the example ID and token below
with values from your session. If you also enabled `--output-project PATH`,
`save_project` persists this edit.

```json
{"api_version":2,"id":4,"command":{"kind":"debug_types","source":"companion","selected":[7]}}
{"api_version":2,"id":5,"command":{"kind":"import_debug_types","token":"3-0123456789abcdef"}}
{"api_version":2,"id":6,"command":{"kind":"save_project"}}
```

The import uses the project root. It reuses equivalent definitions,
renames incoming conflicts and preserves existing definitions. A stale,
replayed or cross-session token fails. The result `debug_types_imported`
reports the number of changes. Importing invalidates affected results,
checks any bound signatures and replays the worker when required. No
prototype or assignment is created. Reopening a project retains copied
records and provenance even without a companion.

### Replay saved prototypes

Saved function overrides replay before analysis of any direct caller.
`annotations` includes formal types, non-default conventions and project
type bindings. Check `info.unapplied_signatures` for per-entry failures.
The function result's `semantics.prototype` reports an applied override's
formal parameter order and return type even when the ABI uses hidden storage.
Refreshing callers reuses the same verified prototype set. The optional
`arguments` field of a signature or applied prototype is `"variadic"` for a
fixed prefix or, for example, `{"registers":["R10","R11"]}` for two custom
integer arguments. Omission uses the ordinary fixed ABI layout.

Rust hosts editing a project offline can create a `FunctionSignature` from
a project definition with `FunctionSignature::from_definition` or call
`bind_types(&data.types)` after an explicit draft edit. Inspect
`StoragePlan::for_signature`, then call
`data.set_signature(entry, Some(signature))` or pass `None` to remove it.
The project drops affected analysis before saving. A worker independently
checks the actual engine storage on reopen. Use `check_types` to verify a
sidecar against a project without retargeting it.

### Inspecting candidate evidence from Rust

Use `analysis.view.insights(&info.architecture)` and
`analysis.semantics.suggested_name(index, &session.local_renames)` on a
function result. A saved view yields saved evidence until refreshed.
`Analyzer::class_tables()` requests a fresh scan and
`ClassReport::base_method` compares a child and parent slot. Pass a
validated import's image format and library list to
`Import::windows_prototype` for an optional Windows API declaration.
These Rust helpers leave JSON command names, call references, annotations
and project records unchanged. See [Decompiler evidence](decompiler.md).

### Looking up a memory object

Each `definition` describes the whole object. Its `base` is the first
address, `size` is the byte count for the image ABI, and `name` is the type
spelling, including the category path for named project types. Use
`[base, base + size)` to identify an object's extent. The project allows
up to 4,096 non-overlapping memory objects. Each must occupy 1 byte to
16 MiB within one data section, including any zero-filled tail, or within
one cleared range in file-backed executable memory.

For explicit strings and pointers, `definition.format` gives the saved
interpretation. `preview` is the escaped string prefix. `pointer` reports
the containing slot's `source`, unsigned `value` and `mapped` flag.
The worker rebuilds these values from the verified image on every open.
The optional `references.pointers` count is the number of defined slots
pointing to this address. In `xrefs`, pointer rows follow instruction evidence
and carry `source` and `target`. Use `from` at the exact slot address or
`to` at its mapped target. They are available before discovery. The
`evidence` field describes the separate discovery results.

The headless listing keeps structures and arrays collapsed. A label, comment,
reference or boundary between file bytes and zero fill can split an object
into multiple `typed` rows. Each row keeps the same object base, size and
name. For arrays, `definition.element` gives the element containing the
row's first byte, its stride in bytes and its zero-based indices. The
`data` command uses the requested byte instead. When paging, follow
`next` even if its address is inside that object. Starting
a listing inside an existing row skips that row. Use `data` to look up any
interior byte, including padding, and `bytes` to read the object's contents.

Suppose a project defines four 16-bit samples at 4210688 and labels the
second sample at 4210690. The first request asks for one body row, the
second continues from `next`, and the third looks up the last byte.

```json
{"api_version":1,"id":12,"command":{"kind":"listing","address":4210688,"rank":"body","length":8,"limit":1}}
{"api_version":1,"id":13,"command":{"kind":"listing","address":4210690,"rank":"body","length":6,"limit":1}}
{"api_version":1,"id":14,"command":{"kind":"data","address":4210695}}
```

These replies assume the samples are in `.data`, discovery has supplied
no reference evidence, and no candidate overlaps the last byte.

```json
{"api_version":1,"id":12,"result":{"kind":"listing","address":4210688,"end":4210696,"rows":[{"kind":"typed","address":4210688,"end":4210690,"definition":{"base":4210688,"size":8,"name":"/demo/Sample[4]","element":{"address":4210688,"size":2,"indices":[0]}}}],"next":{"address":4210690,"rank":"body","length":6},"evidence":"none"}}
{"api_version":1,"id":13,"result":{"kind":"listing","address":4210690,"end":4210696,"rows":[{"kind":"typed","address":4210690,"end":4210696,"definition":{"base":4210688,"size":8,"name":"/demo/Sample[4]","element":{"address":4210690,"size":2,"indices":[1]}}}],"next":null,"evidence":"none"}}
{"api_version":1,"id":14,"result":{"kind":"data","address":4210695,"section":{"index":3,"name":".data","executable":false,"file_backed":true},"definition":{"base":4210688,"size":8,"name":"/demo/Sample[4]","element":{"address":4210694,"size":2,"indices":[3]}},"item":null,"function":null,"references":{"calls":0,"accesses":0,"addresses":0},"evidence":"none"}}
```

### Following a global in pseudocode

In a `function` reply, `result.analysis.semantics.globals` links printed
data symbols to memory. Each entry covers the UTF-8 bytes `[start, end)`
in `result.analysis.text` and supplies the symbol's base `address`. Pass
that address to `data` to look up any saved definition.

For example, if the text starts with `return record.right;` and `record`
is at 4210688, the entry is `{"start":7,"end":13,"address":4210688}`.
The range covers `record` alone. The address stays at the start of the
record even when the field is several bytes into it.

The engine includes only names it can map to a unique data symbol.
The field is omitted when empty. A saved render from an older version
can also lack this field. Use `"refresh":true` to recompute it.
There are at most 4,096 global name ranges and at most 32,768 entries
across `globals` and `tokens` together. The latter holds local and call
tokens. Ranges are ordered within each list and never overlap.

### Decompiler replay

The controller restores saved types on verified analysis workers before
decompilation. Run `info` to check `result.type_warnings` before requesting
any function. This list reports memory assignments the decompiler could
not install, for example because of a conflicting loader symbol or an
unsupported layout. The engine reports the first eight failures and
summarizes any remaining count. The saved definition remains visible in
`data` and `listing`. The last successful replay supplies these warnings,
even after a worker stops. The JSON field is omitted when the list is empty.

A `function` request can reuse a compatible saved result. Send
`"refresh":true` to recompute with the same assignments. Check
`result.analysis.semantics.warnings` for variables the engine could not
uniquely identify or retype, as well as memory type warnings.

The project allows up to 4,096 typed variables, with at most 64 in a
function. A type must exactly fill the variable's original stack or
register storage (1 to 256 bytes). The decompiler checks the function,
storage and analysis identity before retyping a variable. An ambiguous
or stale match leaves the saved assignment available for desktop review.

## Debug information

Debug info is on for a new binary. A reopened project keeps its saved
setting. The Rust `Options` equivalents of the startup options are
`use_debug_info: Some(false)`, `use_debug_info: Some(true)`, and
`debug_info: Some(path)`. Set `allow_debug_type_imports: true` to let
`Analyzer::execute` review and apply debug type imports.

- **Function** semantics include `prototype_source`: `inferred` or
  `debug_info`.
- **Info** adds `use_debug_info` (the effective setting), `debug_status`
  (`enabled`, `disabled`, or `disabled_after_open_failure`), and
  `debug_skipped_functions`. The status describes the setting, not whether
  a given function has a usable prototype.
- If the worker exits or times out during Open with debug info on, the controller retries once
  with it off and adds a warning to `info.warnings`. Checkpoints save the
  disabled setting and the warning, so later opens keep both. A successful
  Open with debug info explicitly enabled clears the warning. Nothing turns
  debug info back on automatically.

Each `function` command still returns one response. The worker finishes the
ordinary inferred render first. Optional debug work then runs in a disposable
fork on a single-threaded Linux worker, or in a separate single-use sibling
worker on Windows and with threaded workers. The response carries the checked
debug render if it was accepted in time, or the inferred render with a
warning. A sibling has its own setup budget before its render budget. When
setup runs out, the result keeps inference with `Debug setup timed out`, and a
later `refresh: true` can still upgrade it. Cancelling while an earlier
sibling is still being reaped ends the command at once with `cancelled`.
[Budgets and warnings](analysis.md#debug-information)

The controller keeps verified prototype decisions and can reuse a clean
debug render while the program context and its call dependencies still match.
PE requests bypass this reuse. `refresh: true` renders anew with the current
decisions. A later `save_project` saves the result with its origin and
signature provenance.

If the worker exits (including at its CPU limit) or misses its deadline
before it returns usable pseudocode, the controller starts one fresh worker
for the same verified image and context. That worker renders the function once
with inference only. No skip is recorded, and Info, the project, and later
opens are unchanged. The function keeps `Debug prototype is unverified` when it
has debug data, and a later `function` or `refresh` can still apply the
prototype. If the retry also fails, the command reports the ordinary error and
the worker stays stopped. Rejected or mismatched replies, engine errors, and
cancellations are never retried this way. A command that needs this retry can
take longer than one worker timeout.

`debug_skipped_functions` lists skips saved by earlier versions, at most
1,024. They still apply, and those functions report `Debug prototypes skipped
for this function after a worker failure`. `--use-debug-info` clears the list.
An engine error in a debug render keeps the function's inferred render, with
`Debug prototypes skipped for this function after a decompiler error`.

## Versions and schema

Every session accepts version 1. `hello` reports the supported range,
commands for the requested version and limits. Older servers may reject
`hello` with `invalid_request`. Treat those as version 1 with only the
commands listed before `hello` in the table above. Version 1 stays
read-only even in an opted-in process. It never issues an import token.
`--listing-edits` enables listing operations and `--allow-debug-type-imports`
enables reviewed type imports. Either switch enables version 2. Use both
to share undo history across these edits. Version 2 also accepts all version
1 commands. Replies use the supported request version. Startup,
oversized, unrecognizable and unsupported-version errors use version 1.
Within a version, replies may gain
fields and new commands may be added, so clients must ignore unknown fields.
For example, comment hits gained `comment_kind`. Clients that strictly
validate replies against a pinned copy of an earlier schema, whose hit objects
allow no extra fields, must refresh it, even for projects with no pre
comments; the current schema accepts hits with or without the field.

[`headless-v1.schema.json`](headless-v1.schema.json) is a JSON Schema
(2020-12) for request and reply lines. Validate a request against
`#/$defs/request` and a reply against `#/$defs/reply`. It describes the
read-only queries completely. For the earlier results, it describes the
top-level fields and global symbol ranges in function replies. The server
also checks the combined token count, text boundaries and mapped addresses.
Other server checks include equal lengths for `hex` `bytes` and `mask`
and the session, query and result that own each continuation.
`utf16_le` or `utf16_be` text is at most 256 UTF-8 bytes and 256 encoded bytes (the schema
bounds it at 128 characters). A `search_text` query is at most 256 UTF-8 bytes
(the schema counts characters). JSON Schema compares numbers by value, so it accepts
`1.0` or `1e0` wherever it accepts `1`; the server requires the
plain-digit spelling described under
[Framing and commands](#framing-and-commands).

The [v2 schema](headless-v2.schema.json) adds `preview_data`, `edit_listing`
and `import_debug_types` with their corresponding replies. Resolve
references to the [v1 schema](headless-v1.schema.json) from the same
directory. The host permissions, review ownership and token freshness
are checked by the server.

## Limits and lifecycle

- Request lines are capped at 64 KiB. A line may end in LF or CRLF; replies
  end in LF. An oversized line returns an error and closes the stream. Replies are capped at 32 MiB and encoded before
  publication. An oversized reply is replaced by a small error.
- A worker request has a 30-second deadline. A command can use multiple
  requests. File I/O and console output have separate lifetimes.
- A lost response reader or a rejected Open returns `worker_failed` without
  starting a fallback worker. If only the optional sibling loses its result,
  the controller keeps the inferred render. Cancellation still ends the command.
- On a failed discovery step, completed batches stay committed. Failed
  seeds or interrupted scans get one retry. A later `discover` may start
  a verified replacement worker and replay names, types and signatures. At most
  three replacement attempts are allowed per session.
- A stopped worker leaves committed results in the controller. `info`,
  `annotations`, `hello`, `functions` and `xrefs` read that retained state,
  and a configured `save_project` still checkpoints. `discover` manages its
  own worker: with unfinished work it can start a verified replacement
  within the restart allowance. Other commands that need the worker return
  `session_closed`. The one exception: when optional debug work stopped the
  worker but its `function` command still returned a result, the next such
  command first starts a verified replacement. Engine errors
  in `function`, `discover`, `strings`, `crypto`, and `search_memory` stop the
  worker and return `worker_failed`. Engine errors in `bytes`, `linkage`,
  `symbols`, `listing`, `search_text`, and `data` return `command_failed` and
  leave the worker running.
- The Rust `CancellationToken` stops in-flight analysis permanently for the
  session. The retained reads and checkpoints above stay available;
  worker-dependent commands and `discover` return `cancelled`. EOF closes the console after the current command. Closing the
  controller reaps the worker before releasing an extracted image.

The Rust integration is `ghidra_rust::headless::Analyzer`. Pass a trusted
executable that supports `--analysis-worker`, plus `Input` and `Options`, to
`Analyzer::open`. The console executable supports this worker mode. A service
wrapper must choose the worker and file paths itself. Version 1 provides
a console and Rust API with read-only queries. HTTP, authentication, cloud
sync, and annotation editing are outside its scope. [Controller](../src/headless.rs) ·
[Console protocol](../src/headless/protocol.rs)

The platform limits also apply here. Linux needs bubblewrap and working
unprivileged user namespaces. Windows x64 requires an executable that supports
the matching [isolated worker protocol](windows.md#build-and-launch).
Windows x64 also uses that worker for SQLite project reads. Rust callers
can use `ProjectWriter::load_with_executable` to request this isolation.
`ProjectData::load` and `ProjectWriter::load` read in process. Use trusted Windows
inputs and trusted projects. [Trust boundaries](analysis.md#resource-limits-and-trust-boundaries)
