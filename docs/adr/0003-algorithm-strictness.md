# 3. Which signatures to accept when verifiers disagree

## Context

The DSS corpus and OpenSSL disagree with each other on some signatures, and padescheck has
to take a side on each.

- **Signed attributes not in DER.** RFC 5652 5.4 says the signature is over the DER
  encoding of the signed attributes. Some signers sign the DER form and send another
  encoding. Others sign the bytes they send. OpenSSL verifies the bytes as sent.
- **The signature algorithm's hash differs from the digest algorithm.** An example is
  `sha3-224WithRSAEncryption` naming SHA3-224 while the signature was made over SHA-256.
  OpenSSL hashes with the digest algorithm and accepts. DSS holds the signature to the
  algorithm it names (DSS1420Test).
- **A detached signature that encapsulates content.** Given the PDF bytes with `-content`,
  OpenSSL still verifies the encapsulated content and accepts. DSS refuses
  (PAdESWithEnvelopingCMSTest).
- **Bytes after the CMS in `/Contents`.** The padding is meant to be zeros. Some files have
  other bytes there.

## Decision

- **Signed attributes:** verify the bytes as sent. If that fails, try the DER
  re-encoding. If that succeeds, accept the signature with PAD009 (medium), which says that
  verifiers using the bytes as sent will reject it. Rejecting outright would report as
  forged a signature that other verifiers accept. Accepting silently would hide a file
  that OpenSSL rejects.
- **Hashes that differ:** follow DSS. The signature must verify with the hash its
  algorithm names. When it verifies only with the digest algorithm's hash, the error says
  so. A signature that verifies with the named hash, different from the digest hash, is
  accepted with PAD015 (low).
- **Encapsulated content in a detached signature:** refuse (PAD004), as DSS does. The
  signature does not sign the document.
- **Trailing bytes:** accept, with PAD012 (info). They are outside the CMS and not signed.
  OpenSSL verifies such a CMS with the bytes still attached (checked by hand on the
  generated trailing-bytes file).

The OpenSSL disagreements these choices cause are listed, with reasons, in
`scripts/openssl-known.txt` (DSS corpus) and `scripts/openssl-known-generated.txt`
(generated files). The differential fails on any other disagreement, and on a listed one
that no longer happens.
