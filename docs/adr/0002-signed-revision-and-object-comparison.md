# 2. The signed revision is the byte-range prefix, compared object by object

## Context

To say what changed after a signature, padescheck needs the document as it was signed and
the document as a viewer shows it now.

The obvious way to find the signed document is to count `%%EOF` markers. It is wrong:
- an embedded PDF (an attachment, a portfolio) has its own;
- an attacker can add more.

The byte range is what the signature actually commits to. The first `br[2]+br[3]` bytes are
exactly what was signed, and they must themselves be a readable PDF ending at `%%EOF`.

Comparing two revisions object by object is the next question. The naive approach diffs
every object, which reports everything the final revision rewrote, even when it wrote the
same content back under the same number. A deep comparison is also wrong. It follows
references from the catalog into the pages and the form, so one changed annotation
surfaces as a change to `/OpenAction`, `/Outlines` and `/Perms` too, because each of those
reaches a page. The first version did exactly that, and the DSS corpus showed it at once:
false PAD021 on files DSS reports clean.

## Decision

- The signed revision is `file[:br[2]+br[3]]`, opened as a PDF of its own (PAD003 if it
  is not one).
- Revisions for PAD030 (lost signatures) come from the cross-reference chain: each
  section's `startxref` and `%%EOF`, not a scan for `%%EOF`.
- The comparison walks the structures a viewer shows from the catalog, the page tree, each
  page's annotations and the AcroForm. It compares them part by part.
  - The roots of those structures are **anchors**: page objects, annotations, fields,
    widgets and signature dictionaries.
  - Elsewhere, a reference to an anchor is equal if it names the same object. Where it
    matters, the anchor itself is compared in its own place.
  - An object is an anchor only if it plays the same parts in both revisions, and an
    annotation or signature value only if it is a dictionary. Otherwise a later revision
    could list a rewritten content stream in a page's `/Annots`. The stream would then
    count as an anchor and be compared by number alone. The first version did that: an
    automated security review of it pointed at the risk, and a test then showed a content
    change hidden completely.
  - A page tree that is too deep, has too many pages, or lists a page twice is reported,
    not silently cut short.
- Each change gets a category: content, annotation, form-fill, signing, LTV, metadata, or
  other. Content, form-fill and annotation follow ISO 32000-2 12.8.2.2, where DocMDP's
  levels are defined. PAD026 compares them with the certification level.
  - `/DSS` and `/Extensions` count as LTV, which padescheck permits at every level.
    Validation data and document timestamps are added to keep a signature verifiable, not
    to change the document.
  - Adding `/F` or `/Ff` lock bits to a field counts as form filling (or signing, on a
    signed field). Signing services lock fields this way as later signers sign; files in
    the DSS corpus do.
  - Anything else in the catalog, a widget outside the form, or a file not appended to
    (its cross-reference chain does not lead back to the signed revision's) counts as
    "other", which no level permits.

## Consequences

- No rendering. A new appearance stream on a field is form filling, whatever it draws.
  DSS renders the pages of both revisions and compares the images for that
  (`DefaultPdfDifferencesFinder`). padescheck does not, and the README says so.
- The categories are a reading of the standard, and DSS's own differ in places. The DSS
  corpus file (`testdata/dss-corpus.json`) notes where the two disagree and why.
