# RFC 9496 vector licence note

`upstream/rfc9496/ristretto255.json` contains only the numeric test-vector values
from appendix A (ristretto255) of RFC 9496, *The ristretto255 and decaf448 Groups*,
by H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley and F. Valsorda
(December 2023), extracted by `conformance/tools/extract_rfc9496.py` from the pinned RFC text:
`https://www.rfc-editor.org/rfc/rfc9496.txt`
(pinned SHA-256 `d875c6e703827da487eae8f0656fd25e4a278f1dcb0f06041669adad27c03ff3`).

The RFC text itself is not committed. RFC 9496 is an IRTF Informational document published
under the IETF Trust's legal provisions for RFCs (see the copyright and licence notice in
the RFC text); the extracted test-vector values are reproduced with attribution for
conformance testing. The decaf448 vectors (appendix B) are not included.
