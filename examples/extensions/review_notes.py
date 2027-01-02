def review(request):
    if request["scope"] != "notes":
        raise ValueError("Expected notes")
    for record in request["records"]:
        text = record["text"]
        bookmark = record["kind"] == "bookmark"
        if request["command"] == "bookmarks" and bookmark:
            yield record["address"], text
        if request["command"] == "tasks" and not bookmark:
            if "TODO" in text.upper() or "FIXME" in text.upper():
                yield record["address"], text


serve(review)
