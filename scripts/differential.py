"""Compare padescheck's verdict on each signature's CMS with OpenSSL's.

    python scripts/differential.py PADESCHECK CORPUS_DIR [KNOWN_FILE]

For every PDF under CORPUS_DIR, padescheck writes each signature's CMS and the bytes its
/ByteRange covers (--extract). OpenSSL then checks the same CMS over the same bytes:

  signatures           openssl cms -verify -binary -inform DER -noverify -content N.signed
  adbe.pkcs7.sha1      the same, with the encapsulated content (the SHA-1 of the bytes)
  document timestamps  openssl cms -verify on the token, and the token's message imprint
                       (openssl ts -reply -token_in -text) against openssl dgst of the bytes

-noverify skips certificate chains: both sides judge the signature alone. Signatures that
padescheck reports as using something it does not verify (PAD006, PAD014) are counted, not
compared. Each disagreement must be listed, with the reason, in KNOWN_FILE (by default
scripts/openssl-known.txt, which is for the EU DSS corpus); anything else fails the run, and so
does a listed disagreement that no longer happens.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return r.returncode, r.stdout.decode("latin-1"), r.stderr.decode("latin-1")


def known(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line:
            key, verdict = line.rsplit(None, 1)
            out[key] = verdict
    return out


def imprint_matches(tstinfo, signed):
    """Read the hash algorithm and message imprint from a TSTInfo with openssl asn1parse
    (openssl ts cannot read tokens whose certificate set holds anything but X.509
    certificates) and compare them with openssl dgst of the signed bytes. In a TSTInfo the
    second OBJECT is the imprint's hash algorithm and the first OCTET STRING is the imprint."""
    rc, text, _ = openssl("asn1parse", "-inform", "DER", "-in", tstinfo)
    if rc != 0:
        return False
    objects = re.findall(r"prim: OBJECT\s+:(\S+)", text)
    octets = re.findall(r"prim: OCTET STRING\s+\[HEX DUMP\]:([0-9A-F]+)", text)
    if len(objects) < 2 or not octets:
        return False
    rc, dgst, _ = openssl("dgst", "-" + objects[1], "-r", signed)
    return rc == 0 and dgst.split()[0] == octets[0].lower()


def main():
    exe, corpus = os.path.abspath(sys.argv[1]), sys.argv[2]
    known_file = sys.argv[3] if len(sys.argv) > 3 else os.path.join(ROOT, "scripts", "openssl-known.txt")
    pdfs = sorted(os.path.join(d, f) for d, _, fs in os.walk(corpus) for f in fs if f.lower().endswith(".pdf"))
    allowed = known(known_file)
    seen_known = set()
    counts = {"agree": 0, "skipped": 0, "disagree-known": 0, "disagree": 0}
    failures = []
    for pdf in pdfs:
        rel = os.path.relpath(pdf, corpus).replace(os.sep, "/")
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([exe, "--json", "--fail-on", "none", "--extract", tmp, pdf], capture_output=True)
            if r.returncode != 0:
                print(f"{rel}: padescheck exit {r.returncode}: {r.stderr.decode(errors='replace').strip()}")
                continue
            report = json.loads(r.stdout)[0]
            for s in report["signatures"]:
                n = s["n"]
                p7s, signed = os.path.join(tmp, f"{n}.p7s"), os.path.join(tmp, f"{n}.signed")
                ids = {f["id"] for f in s["findings"]}
                key = f"{rel}#{n}"
                if not os.path.exists(p7s) or ids & {"PAD006", "PAD014"}:
                    counts["skipped"] += 1
                    continue
                if s["document_timestamp"]:
                    tst = os.path.join(tmp, "tstinfo")
                    rc, _, err = openssl("cms", "-verify", "-binary", "-inform", "DER", "-in", p7s, "-noverify", "-out", tst)
                    theirs = rc == 0 and imprint_matches(tst, signed)
                elif s["subfilter"] == "adbe.pkcs7.sha1":
                    rc, _, err = openssl("cms", "-verify", "-binary", "-inform", "DER", "-in", p7s, "-noverify", "-out", os.path.join(tmp, "inner"))
                    inner = open(os.path.join(tmp, "inner"), "rb").read() if rc == 0 else b""
                    theirs = rc == 0 and inner == hashlib.sha1(open(signed, "rb").read()).digest()
                else:
                    rc, _, err = openssl("cms", "-verify", "-binary", "-inform", "DER", "-in", p7s, "-content", signed, "-noverify", "-out", os.devnull)
                    theirs = rc == 0
                ours = s["valid"]
                if ours == theirs:
                    counts["agree"] += 1
                    continue
                verdict = f"padescheck={'valid' if ours else 'invalid'},openssl={'valid' if theirs else 'invalid'}"
                if allowed.get(key) == verdict:
                    counts["disagree-known"] += 1
                    seen_known.add(key)
                    continue
                counts["disagree"] += 1
                first = err.strip().splitlines()[0] if err.strip() else ""
                failures.append(f"{key}: {verdict}  {first}")
    for f in failures:
        print("DISAGREE", f)
    for k in sorted(set(allowed) - seen_known):
        print("STALE   ", k, "is listed in", os.path.basename(known_file), "but no longer disagrees")
    print(f"{len(pdfs)} files: {counts['agree']} signatures agree, {counts['disagree-known']} known disagreements, "
          f"{counts['disagree']} new disagreements, {counts['skipped']} not compared")
    sys.exit(1 if failures or set(allowed) - seen_known else 0)


if __name__ == "__main__":
    main()
