"""API v1 for a single trusted, explicitly launched analyzer."""
import json
import sys


def serve(analyze):
    raw = sys.stdin.buffer.read(524289)
    if len(raw) > 524288:
        raise ValueError("Request too large")
    request = json.loads(raw)
    if request["api_version"] != 1 or len(request["records"]) > 512:
        raise ValueError("Invalid request")
    rows = []
    for address, text in analyze(request):
        if len(rows) == 512 or len(text.encode("utf-8")) > 512:
            raise ValueError("Result limit exceeded")
        rows.append(dict(address=address, text=text))
    reply = json.dumps(dict(api_version=1, rows=rows), ensure_ascii=False).encode()
    if len(reply) > 524288:
        raise ValueError("Reply too large")
    sys.stdout.buffer.write(reply)
