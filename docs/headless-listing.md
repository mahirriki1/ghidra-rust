# Editing a listing without a desktop

Start an editing session with `ghidra-rust-headless --listing-edits --binary sample.exe --output-project review.grproj`.
Rust hosts set `Options::allow_listing_edits` to `true` before opening the
analyzer. The default denies previews and edits even for direct Rust calls.
You can also open an existing project with `--project`. Supply `--binary`
for an external project. The input bytes stay unchanged. The only write
command is `save_project` and the host chooses its destination.

The default console accepts [version 1](headless.md) requests. With
`--listing-edits`, it also accepts version 2. A version 1 frame still
cannot edit definitions. Ask for `hello` at version 2 to see both
`preview_data` and `edit_listing` alongside the read commands and
`save_project`. Use increasing IDs across both versions. The
[version 2 schema](headless-v2.schema.json) references the adjacent
[version 1 schema](headless-v1.schema.json). Each request is one JSON
line up to 64 KiB. An unreadable frame may receive a version 1 error.

The separate `--allow-debug-type-imports` option grants permission to
apply a reviewed debug type import. When the host enables both options,
one import batch takes one step in the same history as listing edits.
Any committed listing change invalidates an outstanding debug review.
Request the preview again to obtain a fresh token.

## Define a string, a pointer table and an array

Replace these example virtual addresses with mapped addresses from
`info`. All numbers are decimal. A span includes its start and excludes
its end. The sample assumes a file-backed data section starting at
8192 with UTF-8 bytes for café and a zero at 8201. The two bytes after
that zero may contain other data.

```jsonl
{"api_version":2,"id":1,"command":{"kind":"hello"}}
{"api_version":2,"id":2,"command":{"kind":"preview_data","item":{"span":{"start":8196,"end":8204},"format":{"kind":"string","encoding":"utf8","terminated":true}}}}
{"api_version":2,"id":2,"result":{"kind":"data_preview","item":{"span":{"start":8196,"end":8202},"format":{"kind":"string","encoding":"utf8","terminated":true}},"value":{"kind":"string","length":6,"text":"café"}}}
{"api_version":2,"id":3,"command":{"kind":"edit_listing","edit":{"operation":"define","item":{"span":{"start":8196,"end":8202},"format":{"kind":"string","encoding":"utf8","terminated":true}}}}}
{"api_version":2,"id":4,"command":{"kind":"edit_listing","edit":{"operation":"define","item":{"span":{"start":8216,"end":8256},"format":{"kind":"pointer","width":8,"order":"little"}}}}}
{"api_version":2,"id":5,"command":{"kind":"edit_listing","edit":{"operation":"array","span":{"start":8256,"end":8268},"element":{"builtin":"uint16_t"},"dimensions":[2,3]}}}
{"api_version":2,"id":6,"command":{"kind":"edit_listing","edit":{"operation":"undo"}}}
{"api_version":2,"id":7,"command":{"kind":"edit_listing","edit":{"operation":"redo"}}}
{"api_version":2,"id":8,"command":{"kind":"xrefs","address":8216,"direction":"from"}}
{"api_version":2,"id":9,"command":{"kind":"save_project","embed_binary":false}}
```

The line with `result` illustrates the response to request 2. Send only
the lines with `command`. A preview makes no changes. Defining an item
always checks the bytes again. A terminated scan stops after the first
whole zero unit. With `terminated` false, the entire selection is the
string, including any embedded zeros. Use `ascii`, `latin1`, `utf8`,
`utf16_le`, `utf16_be`, `utf32_le` or `utf32_be`. Invalid encoding,
incomplete code units and missing required terminators fail the operation.
The escaped text preview is limited to 512 UTF-8 bytes.

A pointer width is 2, 4 or 8 bytes. The order is `little` or `big`. A
multi-slot selection defines a table. The preview returns a `pointers`
value with a `values` array in slot order. `data` reports the containing
slot and whether the value maps to a nonzero address in the image.
`xrefs` uses exact slot addresses as sources. Null and unmapped values
have no cross-reference. Each listing edit invalidates old xref cursors.

Use `data` on any byte in a defined array to obtain
`definition.element.address`, `size` and `indices`. For example, the
last byte of the array above is at 8267. Its element starts at 8266,
occupies two bytes and has indices `[1, 2]`. Record padding is included
in the element size.

## Other operations

| Operation | Fields and effect |
| --- | --- |
| `data` | Supply `span` and a built-in `element` name such as `uint32_t` for a scalar or repeated element. |
| `array` | Supply `span`, an `element` such as `{"user":7}` for an existing project type, and `dimensions` from outermost to innermost. Use an empty array to infer one dimension. Up to eight positive dimensions must fill the selection exactly. |
| `clear` | Supply a `span` of whole objects or instructions. The selected bytes stay explicitly undefined. |
| `allow_analysis` | Supply an undefined `span` to return those bytes to automatic analysis. |
| `disassemble` | Supply a `selection` for one instruction or exact linear ranges. |
| `function` | Supply an `entry`, a boolean `create` and a `selection`. False edits an existing body. Include its entry instruction. |
| `remove` | Supply an `entry`. Keep unambiguous instructions, prevent automatic promotion and preserve annotations. |
| `undo`, `redo` | Move one step in this session's bounded edit history. A committed new edit drops redo. |

A selection can be `{"mode":"one","address":4096}`,
`{"mode":"ranges","ranges":[{"start":4096,"end":4102}]}` or
`{"mode":"flow","entry":4096}`. Use flow for a recovered body.
The [desktop overlap and size rules](analysis.md#editing-the-listing)
also apply here. A failed edit does not consume history.

The controller verifies the retained source, replays the proposal in a
fresh worker and waits for bounded reference work before publication.
A successful `listing_edited` reply reports `address`, `can_undo`,
`can_redo` and the number of `refreshed_functions` examined, including
failed walks. A type-only history step reports a null address and zero walks.
Partial evidence may include independent saved results.
Run `discover` for whole-program coverage. Save and reopen to share
decisions with the desktop. History stays in memory.
