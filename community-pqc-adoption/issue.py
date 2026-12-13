"""Import a single validated GitHub issue. Issue text never becomes a command or path."""

import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from check import DIRECTORY, validate

TITLE = "Community PQC adoption report"
API = "https://api.github.com/repos/ncsa/pqsee"


def parse(body):
    match = re.fullmatch(r"```csv\n(.+\n)```\n?", body.replace("\r\n", "\n"), re.DOTALL)
    if not match:
        raise ValueError("Expected a single CSV code block")
    raw = match[1].encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:16]
    path = DIRECTORY / f"community-pqc-adoption-{digest}.csv"
    validate(path, raw)
    return path, raw


def api(method, endpoint, **data):
    request = Request(API + endpoint, method=method, headers={
        "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
        "Content-Type": "application/json",
    }, data=json.dumps(data).encode() if data else None)
    with urlopen(request, timeout=20) as response:
        return json.load(response)


def store(path, raw, number):
    endpoint = "/contents/" + path.as_posix()
    for attempt in range(3):
        try:
            existing = api("GET", endpoint + "?ref=main")
        except HTTPError as error:
            if error.code != 404:
                raise
        else:
            if base64.b64decode(existing["content"]).replace(b"\r\n", b"\n") != raw:
                raise ValueError("A different report already uses this filename")
            return "duplicate"
        try:
            # No SHA is supplied, so GitHub cannot overwrite an existing report.
            api("PUT", endpoint, branch="main", message=f"Add community PQC adoption report (#{number})",
                content=base64.b64encode(raw).decode("ascii"))
            return "accepted"
        except HTTPError as error:
            if error.code not in (409, 422) or attempt == 2:
                raise
            time.sleep(attempt + 1)


def process(issue):
    if issue["title"] != TITLE or "pull_request" in issue:
        return "ignored"
    path, raw = parse(issue["body"] or "")
    number = int(issue["number"])
    endpoint = f"/issues/{number}"
    current = api("GET", endpoint)
    if current["state"] != "open" or current["title"] != TITLE or current["body"] != issue["body"]:
        return "changed or closed"
    result = store(path, raw, number)
    api("PATCH", endpoint, state="closed", state_reason="completed")
    return result


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    print(process(event["issue"]))
