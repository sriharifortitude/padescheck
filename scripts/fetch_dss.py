"""Download the PDFs of the EU DSS PAdES validation tests at a pinned commit.

    python scripts/fetch_dss.py OUTDIR

The files are LGPL-2.1, from https://github.com/esig/dss; they are not kept in this
repository. Each one is checked against the git blob hash the commit's tree gives for it, so
a changed or truncated download fails the run. GITHUB_TOKEN, if set, is used for the one API
call (the tree listing); the files themselves come from raw.githubusercontent.com.
"""
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

SHA = "9f3af8f2ca672b8948e0a3ee8687e53adf9f5c33"
PREFIX = "dss-pades/src/test/resources/validation/"
MAX_SIZE = 8 << 20  # testdata/dss-corpus.json was made with the same limit
UA = {"User-Agent": "padescheck-corpus-fetch"}


def fetch(url, headers, timeout):
    for attempt in range(4):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout).read()
        except OSError:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)


def blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + bytes([0]) + data).hexdigest()


def main():
    out = sys.argv[1]
    headers = dict(UA, Accept="application/vnd.github+json")
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    tree = json.loads(fetch(f"https://api.github.com/repos/esig/dss/git/trees/{SHA}?recursive=1", headers, 60))
    if tree.get("truncated"):
        sys.exit("the tree listing is truncated")
    want = [x for x in tree["tree"] if x["type"] == "blob" and x["path"].startswith(PREFIX)
            and x["path"].lower().endswith(".pdf") and x["size"] < MAX_SIZE]
    fetched = 0
    for x in want:
        dst = os.path.join(out, *x["path"].split("/"))
        if os.path.exists(dst):
            with open(dst, "rb") as f:
                if blob_sha(f.read()) == x["sha"]:
                    continue
        data = fetch(f"https://raw.githubusercontent.com/esig/dss/{SHA}/" + urllib.parse.quote(x["path"]), UA, 120)
        if blob_sha(data) != x["sha"]:
            sys.exit(f"{x['path']}: the download does not match the commit's blob {x['sha']}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(data)
        fetched += 1
    print(f"{len(want)} PDFs at esig/dss {SHA[:7]}, {fetched} downloaded")


if __name__ == "__main__":
    main()
