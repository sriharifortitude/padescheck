# 1. Its own PDF and CMS readers, strict where it matters and repairs reported

## Context

What a signature covers depends on how the file is read. The attacks on PDF signatures
work in the gaps between readers:

- One reader follows `startxref` and another rebuilds the cross-reference by scanning, so
  they see different revisions.
- One takes the first of two equal dictionary keys and another the last.
- A `/Length` that does not end the stream is trusted by one reader and corrected by
  another.

A checker that silently repairs like one viewer will agree with that viewer and miss what
another shows.

The Go PDF libraries are written to render or to extract text. They repair quietly and do
not say what they repaired, and none of them gives the byte position of a dictionary's
values. padescheck needs that position: the byte range must leave out exactly the
`/Contents` value of this signature's dictionary, as it sits in the signed revision.

On the CMS side, Go's standard library has no CMS. The common Go CMS packages re-encode
what they parse, and that loses the difference between the signed attributes as sent and
as DER (PAD009). They also refuse BER, which signing libraries still write.

## Decision

`internal/pdf` reads PDF itself:
- what it reads: cross-reference tables, streams and hybrid files; object streams; Flate
  with predictors; ASCIIHex;
- what it records: the span of each value of a dictionary when asked
  (`DictWithSpans`);
- the number syntax it accepts: strict PDF numbers, with no exponents.

Where it has to repair, it repairs as viewers do and records what it did. The repairs:
- a `startxref` or `/Prev` that misses, and a `/Prev` that loops;
- an object offset that misses;
- a `/Length` that does not end the stream;
- a duplicate key, where the last wins.

Each repair is a `Problem`. The report lists them all and raises PAD031, because there
another reader may see another document.

`internal/cms` reads BER and DER and keeps each element's bytes as received. Signed
attributes are verified as received (with the `[0]` tag replaced by SET), then, only if
that fails, as DER. The second case is reported. RSA keys whose public exponent Go refuses
are verified with `math/big` (RFC 8017 8.2.2 and 9.1.2), and are checked against
`crypto/rsa` in the tests.

## Consequences

- More code to own. It is covered by:
  - the DSS corpus (all 140 files open);
  - the OpenSSL differential on every signature;
  - fuzzing of the reader, the object parser and the CMS parser.
- No encryption support (PAD033). It is the largest piece of PDF this leaves out. A
  signature's `/Contents` is never encrypted, so the signature itself can still be checked.
