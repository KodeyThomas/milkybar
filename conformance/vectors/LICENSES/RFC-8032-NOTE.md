# RFC 8032 vector licence note

`upstream/rfc8032/ed25519.json` contains only the numeric test-vector values
from section 7.1 (Ed25519) of RFC 8032, *Edwards-Curve Digital Signature
Algorithm (EdDSA)*, by S. Josefsson and I. Liusvaara (January 2017),
extracted by `conformance/tools/extract_rfc8032.py` from the pinned RFC text:
`https://www.rfc-editor.org/rfc/rfc8032.txt`
(pinned SHA-256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`).

The RFC text itself is not committed; the extractor selects only the
`ALGORITHM`, `SECRET KEY`, `PUBLIC KEY`, `MESSAGE` and `SIGNATURE` values
from section 7.1. RFC 8032 is an IETF Informational document published under
the IETF Trust's legal provisions for RFCs (see the copyright and licence
notice in the RFC text); the extracted test-vector values are reproduced
with attribution for conformance testing. Ed25519ctx (section 7.2) and
Ed25519ph (section 7.3) vectors are not included in this floor.
