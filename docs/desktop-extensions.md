# Desktop search extensions · API v1

An extension is a UTF-8 JSON file with a `.grext` suffix. It defines named
searches that you can run on the active program. This is a declarative API.
There is no native library loading, runtime, shell, network access, project
mutation or startup hook. You can author a manifest with a text editor.

1. Choose **Search → Search extensions… → Load extension…** and select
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
4. Return to **Search extensions…** to disable, enable or remove a package.
   Expand its ID and command count to review the installed definitions and
   command IDs, including for disabled packages.
   The desktop copies the definitions into your local preferences. It does
   not watch the source file or follow paths from it. Treat search literals
   as local plaintext settings. Sharing a project does not share extensions.

## Manifest contract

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
| `hex` | `pattern` | ASCII whitespace separates two-digit hex bytes or `??`. Include at least one concrete byte. |
| `ascii` | `text`, `match_case` | ASCII memory literal. |
| `utf16_le` | `text`, `match_case` | Little-endian UTF-16 memory literal. |
| `text` | `query`, `source`, `match_case` | Literal in loaded metadata. Use `all`, `names`, `imports`, `exports`, `strings`, `labels` or `comments`. |

`match_case` is a JSON boolean. Case-insensitive matching folds ASCII only.
Literals must be nonempty. The normal search limits apply, including 256
pattern bytes, a 256-byte UTF-8 input limit for text and UTF-16 literals,
and a 256-byte encoded limit for UTF-16. Starting a command replaces the
current search in that program. The worker searches mapped image bytes.
Text search uses the same revision-bound loaded data as **Search → Program text…**.

Files are limited to 16 KiB and 1–16 commands. The local catalog accepts up
to eight packages and 64 commands including disabled ones. Its indented
JSON is limited to 40 KiB within the 64 KiB desktop preferences budget.
Review, validation and publication must succeed before changes take effect.
No extension is supplied by a binary or project. API v1 contributes palette
commands only and cannot register key bindings or change built-in actions.
