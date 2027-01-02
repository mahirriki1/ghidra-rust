# Analysis console

Press **Ctrl + backtick** (the grave accent key) or click the terminal
icon in the toolbar. You can also choose **View → Toggle analysis console**
or rebind the command in **Configure shortcuts**. The bottom panel starts
hidden. Drag its top edge to resize it. The chevron maximizes or restores
it. The close button hides it without clearing the transcript.

## Try it on a program

1. Open a binary you trust and let discovery and string scanning finish.
2. Select a function, open the console and enter `function`. The address
   and name follow your selection. A saved prototype takes precedence
   when available.
3. Run `calls`. Select a source address to see the exact call instruction
   and its mapped pseudocode, when available. Select the destination
   address to follow it. Use **Alt+Left** and **Alt+Right** outside the
   input field to move through navigation history.
4. Enter `xrefs` to find references to the current function. Use
   `xrefs main` for an exact symbol or supply a hexadecimal address.
5. Try `strings ready` for a case-insensitive substring search. Enter
   `decode` followed by a returned address to request its bytes in Decode.
   If Decode is disabled, run `extensions` and enable **Decode** in the
   [extension manager](desktop-extensions.md). Then retry the command.

### Native commands

| Command | Result |
| --- | --- |
| `function` | Show the function that owns the selection. |
| `functions` or `functions loop` | Browse functions or filter displayed names. |
| `calls` | Show direct calls from the current graph or loaded discovery index. Inferred indirect targets are excluded. |
| `xrefs [target]` | List loaded direct calls, data accesses and address-taking sites at the exact target. Requires discovery. |
| `strings [text]` | Browse scanned strings or filter the loaded previews. |
| `goto main` or `goto file(20)` | Use Go To resolution, including labels, addresses and file offsets. Mapped data opens in Hex. |
| `decode [target]` | Open Decode and request up to 128 file-backed bytes at the address or selection. |
| `extensions` | Open the [extension manager](desktop-extensions.md). |
| `help`, `clear` | Browse commands or clear the current transcript. |

The console shows up to 256 results per query. Narrow a text filter to
find later matches. A new Native command replaces an unfinished inventory
search. Saved analysis can be stale and references can be partial. An
empty result does not establish that there are no references.
The Native prompt has no operating-system shell.

### Keyboard and output

- Press **Tab** to complete a prefix or browse commands. Use the arrow
  keys and **Enter** to choose a suggestion. Press **Enter** to run.
- **Up** and **Down** recall previous inputs and restore your draft.
  The history icon and previous command lines also let you reuse input.
- **Ctrl+F** in the prompt opens the output filter. **Escape** dismisses
  suggestions or the filter. **Ctrl+L** clears the current output.
- **Output** shows extension activity, errors and a preview of returned
  rows. Use the manager to inspect the full result or review edits.
- Each mode retains up to 1,000 lines and 100 commands in memory.
  Switching or closing programs clears the console. Console history,
  interpreter paths and approvals are never saved in a project.

## Debugger

Start a live session through **Debug** on Windows or Linux x64. The
**Debugger** prompt shows connection state. Use `status` for the last
session message. At a paused stop, try `where`, `registers` and
`backtrace`. Use `step`, `next`, `finish`, `continue` or `pause` to
request the corresponding live action. A request can fail or become
unavailable while another is pending. Check the next stop or `status`.
Runtime addresses only link through the debugger’s verified listing path.
The console cannot start or attach a process or submit raw debugger commands.

## Optional trusted Python session

**Only use a Python interpreter and code you trust.** Starting Python
executes a real local program with your account’s permissions. It can
access the network and read, modify or delete files. Resource limits and
read-only analysis helpers provide no sandbox. Never paste code from an
untrusted binary, project or extension.

With a program open, choose **Native → Start Python…**. Enter the absolute
path of a local Python 3 interpreter. Select **Check interpreter**, verify
the resolved path and SHA-256, then choose **Trust and start Python**.
This approval lasts one session. The one-shot analyzer approval is
independent. Opening a project never starts Python.

Enter one Python statement or expression per submission. Variables persist.
The interpreter uses isolated mode with site initialization disabled.

```python
current_function()
references_to("main")
references_to(0x401000)
strings().filter("Ready")
messages = strings()
len(messages)
help()
```

Helpers return copies of loaded data. String and reference lists contain
at most the first 256 rows, and string previews keep 256 characters.
Filtering applies to that preview. Use Native for broader text searches.
A directly displayed helper result can link to its original desktop rows.
Arbitrary printed addresses remain text.

The stop icon ends Python, including an active command. Hiding the panel
or switching to Native leaves the session alive. Changing the program,
selection or bound analysis revisions ends it and discards pending replies.
The session also stops after 15 minutes idle or a 10-second command timeout.
A command allows 16 helper requests, 2,048 input characters and 8,192
captured output characters, with at most 256 text lines displayed. Linux
also limits total interpreter CPU time to 10 seconds. Stopping Python cannot
undo changes made by the code.
