# padescheck

Checks the signatures in a PDF the way the published attacks on PDF signatures test them.
A viewer that shows "signed and unmodified" is answering three questions, and each has been
got wrong by real viewers:

- **Do the signed bytes cover the document?** The `/ByteRange` must start the file, end at
  the end of a revision, and leave out exactly this signature's `/Contents`, as it sits in
  the revision that was signed. The attacks here are universal signature forgery (USF) and
  signature wrapping (SWA) from Mladenov et al., *1 Trillion Dollar Refund* (CCS 2019).
- **Does the CMS signature verify over them?** This includes the message digest, the
  ESS signing-certificate attribute, and signature and document timestamps.
- **What did later revisions change?** An incremental update can be appended after a
  signature without breaking it: the incremental saving attack (ISA), and the shadow
  attacks of Mainka et al. (NDSS 2021). padescheck compares each signed revision with the
  final document, object by object. It sorts what changed into the categories a
  certification signature's DocMDP level permits (ISO 32000-2, 12.8.2.2) and reports the
  rest.

It reads PDF and CMS itself, with nothing outside Go's standard library, and says where the
file needed repairing to be read. Two readers that repair a broken file differently can
show two different documents.

## Install

```
go install github.com/sriharifortitude/padescheck/cmd/padescheck@latest
```

## Use

The files below are in `testdata/examples`. They were made by the test generator
(`internal/testpdf`) with test keys; CI checks that each example prints what is shown.

A signature with a signature timestamp, then a document timestamp. With `--trust`, the
signer's chain is checked at the time the timestamp proves. A timestamp proves a time only
if its authority chains to a trust anchor with the timestamping key usage, checked now:
anyone can make a token that verifies.

```
$ padescheck --trust ca.pem signed.pdf
signed.pdf: 12223 bytes, 3 cross-reference section(s), 2 signature(s)

signature 1, field "Approval"
  format     ETSI.CAdES.detached, SHA-256
  signer     CN=Alice Signer,O=padescheck tests
  issuer     CN=Test CA,O=padescheck tests
  covers     bytes 0 to 7488 of 12223
  result     byte range intact, signature valid
  claimed    D:20260115100000Z
  timestamp  2026-01-15T11:00:00Z
  chain      trusted at the proved time (revocation not checked)
  changed    later: ltv 1
  info   PAD025 after this signature, later revisions added signatures or validation data: field "Archive": document timestamp added

document timestamp 2, field "Archive"
  format     ETSI.RFC3161, SHA-256
  signer     CN=Test TSA,O=padescheck tests
  issuer     CN=Test CA,O=padescheck tests
  covers     the whole file
  result     byte range intact, signature valid
  timestamp  2026-01-15T11:00:00Z
  chain      trusted at the current time (revocation not checked)
```

A shadow attack in the style of the hide-and-replace variant. The signed revision already
holds a second content stream that no page uses; a revision appended after signing points
the page at it. The signature still verifies, and that is the point:

```
$ padescheck shadow.pdf
shadow.pdf: 7897 bytes, 4 cross-reference section(s), 1 signature(s)

signature 1, field "Approval"
  format     ETSI.CAdES.detached, SHA-256
  signer     CN=Alice Signer,O=padescheck tests
  issuer     CN=Test CA,O=padescheck tests
  covers     bytes 0 to 7657 of 7897
  result     byte range intact, signature valid
  timestamp  2026-01-15T11:00:00Z
  chain      not checked
  changed    later: content 1
  high   PAD020 after this signature, later revisions changed what the pages show: page 1 /Contents
```

A certification signature that permits form filling only, followed by a revision that adds
an annotation and rewrites the signature's `/Reason`:

```
$ padescheck --changes certified-then-changed.pdf
certified-then-changed.pdf: 14434 bytes, 3 cross-reference section(s), 1 signature(s)

signature 1, field "Certification", certification (DocMDP level 2)
  format     ETSI.CAdES.detached, SHA-256
  signer     CN=Alice Signer,O=padescheck tests
  issuer     CN=Test CA,O=padescheck tests
  covers     bytes 0 to 7590 of 14434
  result     byte range intact, signature valid
  timestamp  2026-01-15T11:00:00Z
  chain      not checked
  changed    later: annotation 1
             annotation page 1: FreeText annotation added
  high   PAD007 a later revision changed this signature's dictionary (/Reason): what a viewer shows for it is not what was signed
  medium PAD022 after this signature, later revisions added or changed annotations, which can cover signed content: page 1: FreeText annotation added
  high   PAD026 this certification signature permits level 2 changes only (filling in forms and signing); later revisions made others: page 1: FreeText annotation added
```

The other flags:
- `--json` writes everything as JSON.
- `--extract DIR` writes each signature's CMS (`N.p7s`) and the bytes it covers
  (`N.signed`), to check with another tool.
- `--certs` adds intermediate certificates.
- `--fail-on LEVEL` sets the severity that makes the exit status 1 (default `high`).

Exit status: 0 nothing at or above `--fail-on`, 1 something, 2 a usage error or a file that
is not a readable PDF.

## Findings

| ID | Severity | What |
|---|---|---|
| PAD001 | high | The `/ByteRange` is not four integers, does not start at 0, or reaches past the file. |
| PAD002 | high | The gap in the byte range is not this signature's `/Contents` in the signed revision, or the signed revision's `/ByteRange` differs. |
| PAD003 | high | The signed bytes do not end at the end of a revision (`%%EOF`), or are not a readable revision. |
| PAD004 | high | The signature or document timestamp does not verify, a detached signature encapsulates content, or a timestamp stamps other data. |
| PAD005 | high | No `/Contents`, or not a readable CMS SignedData. |
| PAD006 | medium | Uses something padescheck does not verify (an algorithm, curve or `/SubFilter`). |
| PAD007 | high | A later revision changed the signature dictionary itself (`/Reason`, `/M`, `/Name`...). |
| PAD008 | high, medium | The signing-certificate attribute names another certificate (high), or a PAdES signature has none (medium). |
| PAD009 | medium | The signature verifies only over the signed attributes re-encoded as DER. |
| PAD010 | high | A signature timestamp does not verify or stamps something else. |
| PAD011 | low | The document is digested with SHA-1. |
| PAD012 | info, low | BER rather than DER, bytes after the CMS in `/Contents` (info), or several signers (low). |
| PAD013 | info | A PAdES signature with a signing-time attribute. |
| PAD014 | medium | The CMS does not include the signer's certificate (give it with `--certs`). |
| PAD015 | low | The digest algorithm and the signature algorithm's hash differ. |
| PAD020 | high | After the signature, what a page shows changed: content streams, resources, pages added or removed. |
| PAD021 | high | After the signature, changes no signing workflow makes: a new open action, a widget outside the form, the file rewritten rather than appended to. |
| PAD022 | medium | After the signature, annotations were added or changed. |
| PAD023 | low | After the signature, form fields were filled in. |
| PAD024 | low | After the signature, document metadata changed. |
| PAD025 | info | After the signature, signatures, timestamps or validation data (`/DSS`) were added. |
| PAD026 | high | A certification signature's DocMDP level does not permit what later revisions changed. |
| PAD027 | medium | A certification signature that is not the first signature. |
| PAD030 | high | An earlier revision had a signature that the final document's form no longer has. |
| PAD031 | medium | Reading the file needed repairs (listed). |
| PAD032 | info | No signatures. |
| PAD033 | medium | The file is encrypted, and padescheck does not decrypt it. |
| PAD040 | high | With `--trust`: the signer's certificate does not chain to a trust anchor at the proved time (or now, without one), or a timestamp authority is not trusted for timestamping now. |

## What is tested

- **The EU DSS test corpus.** These are the 140 PDFs of the DSS PAdES validation tests, at
  a pinned commit. `scripts/fetch_dss.py` downloads them and checks each against the
  commit's git blob hash.
  - `testdata/dss-corpus.json` records padescheck's verdict on every file, and CI checks it
    on each run.
  - For 28 files the verdict was compared by hand with what the DSS test that loads the
    file asserts. 23 agree. The others are listed in the file with the reason: a Brainpool
    certificate Go cannot read, a certificate DSS does not identify, a malformed CMS that
    DSS does not find, and two appearance changes padescheck reports as PAD021.
- **Against OpenSSL.** `scripts/differential.py` has OpenSSL check each signature's CMS
  over the bytes padescheck says it covers (`openssl cms -verify -binary -noverify`). For
  document timestamps, it checks the token's imprint against `openssl dgst`.
  - DSS corpus: 303 signatures agree. 4 disagree, each listed in
    `scripts/openssl-known.txt` with the reason. In two, OpenSSL verifies a detached
    signature's encapsulated content. In the other two, OpenSSL hashes with the digest
    algorithm when the signature algorithm names SHA3. 10 are not compared: signatures
    padescheck cannot verify (PAD006, PAD014) or whose byte range is unusable.
  - 16 generated files, 18 signatures: ECDSA, RSA PKCS#1 v1.5, RSA-PSS and Ed25519;
    SHA-1 to SHA-512; `adbe.pkcs7.sha1`; signature and document timestamps; tampered bytes;
    a wrong message digest. 17 agree. The one that does not is the signed attributes
    written out of DER order: padescheck accepts it with PAD009, OpenSSL refuses it.
- **The attacks**, each built by the test generator and checked for the finding it should
  raise:
  - byte ranges past the file, not from 0, short of the end, past `%%EOF`, and wider
    than `/Contents`;
  - a `/ByteRange` rewritten in a later revision, and one that differs from what the
    signed revision says;
  - shadow hide (an unused object shown later); content streams rewritten; pages added;
  - annotations added; forms filled and locked; signed fields locked or moved;
    `/SigFlags` changed; metadata changed; an open action added;
  - a signature dictionary rewritten; a signature field removed; a file rewritten rather
    than appended to;
  - DocMDP levels 1, 2 and 3 against form filling, annotations and timestamps, and
    certification after another signature;
  - a rewritten content stream or font that a later revision also lists as an
    annotation, or as a signature field's value, so as to pass as an object compared by
    number alone; a page listed twice in the page tree;
  - timestamps from a self-made authority, and from a trusted certificate without the
    timestamping key usage, which must not move the time the signer's chain is checked
    at.
- **CMS:**
  - every digest and signature algorithm above, with BER outer encodings;
  - certificates missing or given separately;
  - signing-certificate attributes that name another certificate;
  - RSA keys with exponents Go's `crypto/rsa` refuses, checked against `crypto/rsa` with
    keys it accepts;
  - malformed input: truncation, nesting depth, length overflow.
- **The PDF reader:**
  - objects and their syntax errors;
  - cross-reference tables, streams and object streams;
  - repairs: wrong `startxref`, `/Prev` loops, `/Prev 0`, shifted offsets;
  - Flate with PNG and TIFF predictors, with a decompression-bomb limit; generations;
    revisions.
- **Fuzzing** of the PDF reader, the object parser, CMS parsing and verification, and the
  whole check.
- **Mutation testing:** `scripts/mutate.py` has 51 mutants. Each removes or bends one
  check: byte range, CMS, change categories, anchors, DocMDP, timestamp trust, repairs,
  output escaping. All 51 are killed. The first runs left 7 alive, each a missing test:
  - a range that reaches past `%%EOF` into a readable file;
  - a signed revision whose own `/ByteRange` differs from the final one;
  - a content type other than id-data;
  - a content-type attribute that does not match;
  - `/SigFlags` changed;
  - a signed field locked or moved;
  - a content stream listed in `/Annots` already in the signed revision.

## What it does not do

- **No visual comparison.** padescheck compares objects, not rendered pages. A change it
  sorts as form filling can still show different text. For example, a new appearance
  stream on a field is form filling under DocMDP. DSS also renders pages and compares them;
  padescheck does not.
- **FieldMDP** (field locks in `/Reference` with `/TransformMethod /FieldMDP`) is not
  enforced. Lock-bit changes on fields are recognised as locking, but which fields a
  signature locks is not checked.
- **No revocation.** No OCSP, no CRL, no use of the CRLs and OCSP responses in `/DSS`.
  Chains are checked only with `--trust`, and the result says that revocation was not
  checked.
- **No long-term validation.** padescheck checks that timestamps verify and what time they
  prove. It does not validate the TSA's chain at that time against archived revocation
  data.
- **Not verified:**
  - `adbe.x509.rsa_sha1` signatures;
  - DSA keys;
  - curves Go does not read (Brainpool);
  - RSASSA-PSS with an MGF1 hash other than the message hash.

  Each is reported as PAD006.
- **Encrypted files** are not decrypted (PAD033). `/Contents` is not encrypted, so the
  signature itself is still checked.

## Licence

MIT. The DSS corpus is not part of this repository; it is LGPL-2.1, from
https://github.com/esig/dss.
