# Desktop extensions and scripting

The puzzle button on the toolbar lists enabled bundles, with pinned tools
first. Choose **Decode** or **FindCrypt** to open a workspace tab. Choose
another package to see its commands before running one. You can also
press `Ctrl+Shift+P` and type the command name.

### Opening and closing tool tabs

- Open **Decode** with pasted input, or send bytes from **Hex / Memory Map**,
  Strings or a listing instruction. **View → String Decoder** and existing
  shortcut assignments still work.
- Open **FindCrypt** to inspect existing results. Choose **Scan constants**
  to request a scan. **Analysis → Auto analyze…** offers a separate,
  initially unchecked option. Pinning a tab never starts a scan.
- **Pin** keeps a tab across programs and desktop restarts. It also pins
  the corresponding **Open** command in the palette. Other command pins
  only affect discovery. Unpin and choose **×** to close a tab. Narrow
  headers put controls in **More actions**.
- Closing a tab keeps its inputs and results in that program. A valid
  pending result can arrive without reopening a closed or disabled tool.
  Disabling hides commands and suspends shortcuts and automatic scans.
  Re-enabling makes saved bindings and pins available again. Saved scan
  results and decoded annotations remain in projects.
- With Decode disabled, select a string and press `X` to inspect its
  references. Tree data links, data annotations and FindCrypt hits open
  in Hex. Back and Forward retain the data span, including data mapped
  at address zero. Listing, Function Graph, Decompiler, Strings, References,
  Hex / Memory Map and Search remain core views.

### Managing packages

Choose **Manage extensions…** in the puzzle menu or **Search → Extensions…**.
Filter by name, command, runtime or ID.
Use the filter icon to show enabled or disabled packages. At narrow widths,
the sidebar button switches between the list and the selected package.

- **Commands** runs against the current program. Click a result to inspect
  details and open the address, reference site or type definition.
  Use the pin button to put a command near the top of the command palette
  (default `Ctrl+Shift+P`). Use Tab, Enter and Escape for keyboard access.
- **Permissions** shows the data each command can request. Set **Propose
  labels** to **Deny** to block those commands. **Ask** requires review.
- **Manifest** or **Source** shows the installed definition. **Install…**
  opens a review before saving a local file or restores a removed bundle.
  The switch enables or disables a package. Use **… → Remove extension…**
  to remove it and its pins. **Activity** holds the last 25 events this session.
- Preferences hold local definitions, including any Python source, pins
  and permission choices in plaintext. Keep secrets out of extensions.
  Projects and imports never install or launch tools automatically.

## Try the bundled commands

Open a trusted program and run **Analysis → Auto analyze…** with strings,
discovery and data references enabled. Wait for the scans to finish.
Results depend on the loaded inventory, including any saved analysis.
A missing reference in a partial index does not prove data is unused.

| Extension | What to try |
| --- | --- |
| Decode | Select bytes in Hex, choose **Decode selection**, and inspect the source address before saving an annotation. |
| FindCrypt | Open the tab to review cached candidates or request a new scan. Read the [signature provenance and limits](crypto-signatures.md) before interpreting hits. |
| String Lens | List exact string-start accesses and address references, or strings without those references. Inspect up to 32 sites per row. **Suggest data labels** generates names from string previews and addresses. |
| Call Paths | Select a function, then show callers or callees. Each direct call site has a row. Follow the function or inspect the site. Inferred candidates stay out of the list. |
| Review Notes | Add a comment containing `TODO` or `FIXME`, or create a bookmark. Run the corresponding command with a trusted Python 3 interpreter. Review the included [script](../examples/extensions/review_notes.py) under Source. |
| Hex Patterns | Run the [wildcard and UTF-16 searches](../examples/extensions/hex-patterns.grext) on a build of [sample.c](../tests/fixtures/sample.c). Results, progress and cancellation use the Search pane. |
| Type Explorer | List project structures and sizes, then open a definition in the Data Type Manager. List saved function prototypes and go to their entries. |
| Ghidra Bridge | Explicitly select a UTF-8 PROGRAM XML export. Preview primary user-defined symbols or supported comments. The [XML import rules](analyst-workflow.md) apply. No converter or Java plugin runs. This preview assumes the same addresses, cannot verify the source program, and disables navigation for unmapped rows. Raw maps and selected slices are excluded. |

Analyzer views cap output at 512 rows. Re-run after changing programs,
selection, annotations or loaded analysis. **Cancel** discards a pending
result. Search commands replace the current search and use its own limits.

### Apply labels

Only file-backed string starts outside executable sections qualify.
Existing analyst labels, known export addresses and import slots are
excluded. Check the addresses and proposed names. Uncheck unwanted rows
and choose **Apply selected**. The desktop rechecks the retained binary
snapshot, current review, permissions and annotation budgets. It commits
the selection together or discards it. **Undo labels** reverses the last
batch while current. The ordinary Undo and Redo history also applies.
Save the project to keep changes. No command can directly mutate a project
through the analyzer protocol.

## External analyzer API v1

**Run only code and interpreters you trust, from directories you control.**
An external program runs as your user, outside the analysis worker sandbox.
It can read or change files, contact the network and perform other actions
independently of this API. The desktop cannot undo external side effects.
API permissions restrict what the desktop sends and accepts. They provide
no OS isolation, publisher verification or protection against replacement
of a dependency. Never choose the program under analysis as the tool.

1. Build the [Rust analyzer](../examples/extension-analyzer.rs) with
   `cargo build --locked --example extension-analyzer`. Open a program
   with scanned strings containing `=`. Install
   [assignment-labels.grtool](../examples/extensions/assignment-labels.grtool).
2. Run its command and select `target/debug/examples/extension-analyzer`
   (`.exe` on Windows). Review the canonical path, SHA-256 and data scope.
   **Trust and run once** authorizes only this invocation. The desktop
   checks the executable again before launch. It stores no executable path.
3. For Python, install [tasks.grtool](../examples/extensions/tasks.grtool)
   and select a local Python 3 interpreter instead. The desktop passes the
   [SDK](../examples/extensions/ghidra_rust.py) followed by the displayed
   script via `-I -S -B -X utf8 -c`. No interpreter is bundled or needed
   for other commands. These examples use the standard library.

A `.grtool` is a separate UTF-8 JSON format, up to 16 KiB. Its complete
required fields are shown in the Rust example's manifest. ID, name and
title follow the search package rules below. The single command has ID
`run`. The optional `python` array contains up to 128 printable ASCII
source lines, 256 bytes each and 8 KiB including one LF per line. An absent
or empty array means a native executable with no arguments. Unknown fields,
versions, paths and startup hooks are rejected. No shared library is loaded
into the desktop. Use a different ID for a different package kind.

A tool receives **one** UTF-8 JSON request on stdin ending at EOF. Write one
JSON response to stdout and exit successfully. No prompts, logging on
stdout or additional frames. Both frames are limited to 512 KiB, 512
records or rows, and 512 UTF-8 bytes per text field. Addresses are unsigned
64-bit JSON integers. Example exchange for a read-only tool:

```json
{"api_version":1,"command":"run","scope":"notes","truncated":false,"records":[{"address":4096,"kind":"Pre","text":"TODO verify length"}]}
```

```json
{"api_version":1,"rows":[{"address":4096,"text":"TODO verify length"}]}
```

`scope` selects one stream. `notes` includes nonempty comment kinds and
`bookmark` records, `strings` includes previews with encoding as `kind`,
and `functions` includes function names with kind `function`. The built-in
Review Notes script receives command `tasks` or `bookmarks`. `truncated`
flags a clipped record or list in the request. Loaded analysis can itself
be incomplete. No binary, project file, path, or API callback is supplied.
Every returned address must occur in the request. Text must be nonblank.
For `propose_labels: true` only `strings` is valid. Each row proposes an
ASCII identifier (letter or underscore first, then letters, digits or
underscores, at most 256 bytes) at a distinct address. Ineligible starts
are filtered before review. Other tools return read-only rows.

Use [`extensions::sdk::serve`](../src/extensions/sdk.rs) in Rust or
`serve(analyze)` in Python. The wire version is independent of `.grext`
and [headless API](headless.md) versions. A launch uses no shell. The
desktop limits executable size to 128 MiB and waits up to ten seconds.
Windows uses a one-process memory-limited job. Linux uses resource limits
and a separate process group. Tools must not spawn children. Cancellation
cannot contain arbitrary external processes. Choose trusted code only.

## Data-only search extensions · API v1

A search extension is a UTF-8 JSON file with a `.grext` suffix. It defines named
searches that you can run on the active program. This is a declarative API.
There is no native library loading, runtime, shell, network access, project
mutation or startup hook. You can author a manifest with a text editor.

1. Choose **Search → Extensions… → Install… → Install from file…** and select
   [fixture-inspection.grext](../examples/extensions/fixture-inspection.grext).
2. Review the package ID and the exact parameters of every command.
   Directional controls in search text appear as JSON escapes. Select
   **Install and enable**. Importing the same ID again offers **Replace and
   enable**. Cancel preserves the previous version.
3. Open a binary built from [sample.c](../tests/fixtures/sample.c), press
   **Ctrl+Shift+P**, type `fixture wildcard`, and press Enter. The Search
   pane shows the ordinary memory search, with its usual progress, limits,
   cancellation, and result navigation. The fixture contains two matching
   markers. The name search depends on `branch_loop` being in the loaded
   name inventory.
4. Return to **Extensions…** to disable, enable or remove a package.
   Open **Manifest** to review each command ID and search definition.
   The desktop copies the definitions into your local preferences. It does
   not watch the source file or follow paths from it. Treat search literals
   as local plaintext settings. Sharing a project does not share extensions.

## Check a package before installation

The [Rust checker](../examples/check-extension.rs) reads the named package
and prints its validated commands and parameters. It does not open a
program, install anything, start a worker or execute the searches.

```sh
cargo run --locked --example check-extension -- examples/extensions/fixture-inspection.grext
cargo run --locked --example check-extension -- examples/extensions/fixture-inspection.grext --request marker 1
```

The second command writes a single [headless API v1](headless.md) JSON
request to standard output. Review it before using it with a console
session. Supply the local command ID and a positive request ID greater than
any previously used in that stream. The request asks for the first page of
`search_memory` or `search_text`. To fetch a subsequent page, keep the same
search, send its `next` value as `cursor` and increase the request ID.
Text queries see only the sources already loaded by that console session.
The console does not read installed packages or desktop preferences.

Rust callers can use [`ghidra_rust::extensions`](../src/extensions.rs).
`Package::from_slice` and `Package::load` apply the desktop import checks.
Iterate `package.commands()` for a command's ID, title and reviewed JSON
parameters. `command.query()` returns a typed headless search command and
`command.request_json(id)` produces the complete request without a trailing
line feed. The JSON manifest and console frame are the versioned contracts.
The Rust functions follow this crate's release version.

## Manifest contract

Associate `*.grext` with the [local JSON Schema](desktop-extensions-v1.schema.json)
in an editor that supports Draft 2020-12. Set the association in the editor
because the manifest rejects extra fields, including `$schema`. The schema
checks the structure and character counts. Run `check-extension` as well to
verify encoded byte limits, uniqueness, hexadecimal syntax and wildcard rules.

```json
{
  "api_version": 1,
  "id": "fixture.tools",
  "name": "Fixture tools",
  "commands": [
    {
      "id": "marker",
      "title": "Fixture wildcard marker",
      "search": { "kind": "hex", "pattern": "D9 6E A5 ?? B7 C8" }
    }
  ]
}
```

The example shows all required package and command fields. Unknown fields
and unsupported versions are rejected. IDs are 1–48 characters, start with
a lowercase ASCII letter and may then contain lowercase letters, digits, `.`,
`_` and `-`. Names and titles contain 1–64 printable ASCII characters, with
no surrounding spaces. Each command ID and title must be unique within a
package. Commands are identified by `package-id/command-id`. The palette
labels contributions with **Extension**.

| Search kind | Other required fields | Matching rules |
| --- | --- | --- |
| `hex` | `pattern` | ASCII whitespace separates two-digit hex bytes or `??`. Include at least one concrete byte. The input including spaces is limited to 768 bytes. |
| `ascii` | `text`, `match_case` | ASCII memory literal. |
| `utf16_le` | `text`, `match_case` | Little-endian UTF-16 memory literal. |
| `utf16_be` | `text`, `match_case` | Big-endian UTF-16 memory literal. |
| `text` | `query`, `source`, `match_case` | Literal in loaded metadata. Use `all`, `names`, `imports`, `exports`, `strings`, `labels` or `comments`. |

`match_case` is a JSON boolean. Case-insensitive matching folds ASCII only.
Literals must be nonempty. The normal search limits apply, including 256
pattern bytes, a 256-byte UTF-8 input limit for text and UTF-16 literals,
and a 256-byte encoded limit for UTF-16. Starting a command replaces the
current search in that program. The worker searches mapped image bytes.
Text search uses the same revision-bound loaded data as **Search → Program text…**.

Files are limited to 16 KiB and 1–16 commands. The local catalog accepts up
to eight imported packages and 64 imported commands including disabled ones.
Bundled commands do not consume these slots. Its indented
JSON is limited to 40 KiB within the 64 KiB desktop preferences budget.
Review, validation and publication must succeed before changes take effect.
No extension is supplied by a binary or project. Search packages cannot register key bindings or change built-in actions.
