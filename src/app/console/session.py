"""Bundled bridge for an explicitly trusted, interactive Python process."""
import contextlib
import json
import sys
import traceback


def send(**message):
    wire.write(json.dumps(message, ensure_ascii=True) + "\n")
    wire.flush()


class Output:
    def __init__(self):
        self.parts = []
        self.left = 8192

    def write(self, text):
        if text and self.left:
            self.parts.append(text[:self.left])
            self.left -= len(self.parts[-1])
        return len(text)

    def flush(self):
        pass


class Rows(list):
    def filter(self, text):
        return Rows(row for row in self if text.casefold() in str(row).casefold())


def display(value):
    # Only return indices into the desktop's most recent response. Arbitrary
    # printed addresses and rows from previous commands stay plain text.
    rows = value if isinstance(value, Rows) else [value]
    if rows and not shown and all(id(row) in preview for row in rows):
        shown.extend(preview[id(row)] for row in rows[:256])
    else:
        sys.__displayhook__(value)


def query(kind, target=""):
    preview.clear()
    shown.clear()
    send(kind=kind, target=target)
    reply = json.loads(source.readline())
    if "error" in reply:
        raise ValueError(reply["error"])
    if reply.get("saved"):
        print("Saved analysis · references may be partial.")
    if reply.get("limited"):
        print("Preview limited to the first 256 rows.")
    latest[:] = reply["rows"]
    preview.update((id(row), index) for index, row in enumerate(latest))
    return latest


def current_function():
    return query("function")[0]


def references_to(target):
    if isinstance(target, int):
        target = hex(target)
    return Rows(query("references", str(target)))


def strings():
    return Rows(query("strings"))


def help():
    print("current_function(), references_to(name_or_address), strings()")
    print("Use .filter(text) on rows. Results are read-only previews.")


wire, source = sys.stdout, sys.stdin
sys.displayhook = display
latest, preview, shown = [], {}, []
scope = dict(current_function=current_function, references_to=references_to,
             strings=strings, help=help, __name__="__console__")
send(kind="ready")
for request in source:
    latest.clear()
    preview.clear()
    shown.clear()
    output = Output()
    failed = False
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            exec(compile(json.loads(request), "<console>", "single"), scope)
        except BaseException:
            failed = True
            traceback.print_exc(limit=6)
    text = "".join(output.parts)
    if not output.left:
        text += "\n[Output truncated]"
    send(kind="done", text=text, failed=failed, show=shown)
