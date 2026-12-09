"""Mutation testing: each mutant removes or bends one check, and the tests must notice.

    python3 scripts/mutate.py [--only N]

Applies each mutant to the source in turn, restoring it afterwards (also on Ctrl-C), runs
`go test ./...`, and lists the mutants the tests did not kill. Strings holding Go escapes
are raw (r"..."), so that "\x00" is the four characters the Go source has.
"""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NL, TAB = "\n", "\t"
CHECK = "internal/pades/check.go"
DIFF = "internal/pades/diff.go"
VERIFY = "internal/cms/verify.go"

MUTANTS = [
    # The byte range.
    (CHECK, "case br[0] != 0 || br[1] <= 0 || br[2] < br[1] || br[3] < 0:", "case false:"),
    (CHECK, "if !endsAtEOF(data[:end]) {", "if false {"),
    (CHECK, 'case spans["Contents"] != pdf.Span{Start: br[1], End: br[2]}:', "case false:"),
    (CHECK, "if got := byteRange(sd, dict); fmt.Sprint(got) != fmt.Sprint(br) {", "if got := byteRange(sd, dict); false && fmt.Sprint(got) != fmt.Sprint(br) {"),
    (CHECK, "if ks := newDiffer(sd, final).changedKeys(d0, d, nil, 0); len(ks) > 0 {", "if ks := newDiffer(sd, final).changedKeys(d0, d, nil, 0); false && len(ks) > 0 {"),
    # The CMS signature.
    (CHECK, "if !bytes.Equal(sd.Content, sum[:]) {", "if false {"),
    (CHECK, "if sd.Content != nil {", "if false {"),
    (CHECK, "if !sd.IsData() {", "if false {"),
    (CHECK, "case !v.OK():", "case false:"),
    (CHECK, "if v.ReEncoded {", "if false {"),
    (CHECK, 'case v.SigningCertRef != "" && !v.SigningCertMatch:', "case false:"),
    (CHECK, 'case v.SigningCertRef == "" && pades:', "case false:"),
    (CHECK, "if pades && si.HasSigningTime() {", "if false {"),
    (CHECK, "case !ts.ImprintOK:" + NL + TAB * 3 + 's.add("PAD004"', "case false:" + NL + TAB * 3 + 's.add("PAD004"'),
    (CHECK, "case !ts.ImprintOK:" + NL + TAB * 4 + 's.add("PAD010"', "case false:" + NL + TAB * 4 + 's.add("PAD010"'),
    (CHECK, 'if v.Hash == crypto.SHA1 || s.SubFilter == "adbe.pkcs7.sha1" {', "if v.Hash == crypto.SHA1 {"),
    (CHECK, r'if n := len(bytes.TrimRight(rest, "\x00")); n > 0 {', "if n := 0; n > 0 {"),
    (CHECK, "case errors.Is(v.Err, cms.ErrNoCertificate):", "case false:"),
    # Changes after a signature, and what certification permits.
    (CHECK, "if !extends {", "if false {"),
    (CHECK, "m[Signing], m[FormFill], m[Metadata] = true, true, true", "m[Signing], m[FormFill], m[Metadata], m[Annotation] = true, true, true, true"),
    (CHECK, "if p >= 3 {", "if p >= 2 {"),
    (CHECK, "if i != 0 {" + NL + TAB * 3 + 's.add("PAD027"', "if false {" + NL + TAB * 3 + 's.add("PAD027"'),
    (CHECK, 'if v, ok := d.R(tp["P"]).(pdf.Int); ok && v >= 1 && v <= 3 {', 'if v, ok := d.R(tp["P"]).(pdf.Int); false && ok && v >= 1 && v <= 3 {'),
    (CHECK, "if have[k] || reported[k] {", "if true {"),
    (CHECK, "if len(problems) > 0 {", "if false {"),
    (DIFF, "if df.anchors[rx.Num] || df.anchors[ry.Num] {", "if false {"),
    (DIFF, "if n != 0 && kb[n] == k {", "if n != 0 {"),
    (DIFF, "if a, _ := d.R(r).(pdf.Dict); isAnnotation(a) {", "if a, _ := d.R(r).(pdf.Dict); a != nil {"),
    (DIFF, 'return d != nil && (t == "" || t == "Annot") && annotationTypes[d.Name("Subtype")]', "return d != nil"),
    (DIFF, "for _, w := range skipped {" + NL + TAB * 2 + "df.add(Other, w)", "for _, w := range skipped {" + NL + TAB * 2 + "_ = w"),
    (CHECK, 'if opt.Roots == nil || s.Chain != "not trusted" {', "if true {"),
    ("internal/pades/form.go", 'skipped = append(skipped, fmt.Sprintf("object %v appears more than once in the page tree", ref))', "_ = ref"),
    (CHECK, "if err := verifyChain(ts.Cert, extra, opt, dss, time.Now(), x509.ExtKeyUsageTimeStamping); err != nil {", "if err := error(nil); err != nil {"),
    (CHECK, "if eku == x509.ExtKeyUsageTimeStamping && !slices.Contains(cert.ExtKeyUsage, eku) {", "if false {"),
    (DIFF, 'case "SigFlags":', 'case "SigFlagsX":'),
    (DIFF, "if x.isSig() {", "if false {"),
    (DIFF, 'case "V", "AS", "AP", "MK", "DV", "I", "DA":', 'case "AS", "AP", "MK", "DV", "I", "DA":'),
    (DIFF, 'case "Version", "Metadata", "StructTreeRoot", "MarkInfo", "Lang",', 'case "Version", "Metadata", "StructTreeRoot", "MarkInfo",'),
    # CMS verification.
    (VERIFY, "v.DigestOK = subtle.ConstantTimeCompare(got, digest) == 1", "v.DigestOK = true"),
    (VERIFY, "if o, err := ct[0].Values[0].oid(); err != nil || !o.Equal(sd.ContentType) {", "if false {"),
    (VERIFY, "return ver, bytes.Equal(want, hashOf(h, cert.Raw))", "return ver, true"),
    (VERIFY, "v.ReEncoded = true", "v.ReEncoded = false"),
    (VERIFY, "if !sd.ContentType.Equal(oidTSTInfo) {", "if false {"),
    (VERIFY, "ts.ImprintOK = bytes.Equal(info.Imprint, hashOf(info.Hash, data))", "ts.ImprintOK = true"),
    # Reading the file.
    ("internal/pdf/doc.go", "if e.kind == inFile && e.gen != r.Gen {", "if false {"),
    ("internal/pdf/doc.go", "if err != nil || seen[off] {", "if err != nil {"),
    ("internal/pdf/doc.go", 'd.problemf("object %v: cross-reference offset %d is wrong; found at %d", r, off, roff)', "_ = roff"),
    ("internal/pdf/parse.go", "p.dup(key, int64(start))", "_ = start"),
    ("internal/pdf/parse.go", "if outer {", "if false {"),
    # Output.
    ("cmd/padescheck/main.go", "if worst(rep) >= threshold && status == 0 {", "if worst(rep) > threshold && status == 0 {"),
    ("cmd/padescheck/main.go", "if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {", "if r == unicode.ReplacementChar || unicode.IsControl(r) {"),
]


def go_test() -> bool:
    return subprocess.run(["go", "test", "-count=1", "./..."], cwd=ROOT, capture_output=True).returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int)
    a = ap.parse_args()
    for n, (rel, old, _) in enumerate(MUTANTS):
        count = (ROOT / rel).read_text(encoding="utf-8").count(old)
        if count != 1:
            sys.exit(f"mutant {n}: {old!r} is in {rel} {count} times")
    if not go_test():
        sys.exit("the tests fail before any mutant is applied")
    alive = []
    for n, (rel, old, new) in enumerate(MUTANTS):
        if a.only is not None and n != a.only:
            continue
        path = ROOT / rel
        src = path.read_text(encoding="utf-8")
        try:
            path.write_text(src.replace(old, new), encoding="utf-8", newline="\n")
            killed = not go_test()
        finally:
            path.write_text(src, encoding="utf-8", newline="\n")
        print(f"{n:2} {'killed' if killed else 'ALIVE '} {rel}: {old.splitlines()[0][:70]}", flush=True)
        if not killed:
            alive.append(n)
    if a.only is None:
        print(f"{len(MUTANTS) - len(alive)} of {len(MUTANTS)} killed")
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
