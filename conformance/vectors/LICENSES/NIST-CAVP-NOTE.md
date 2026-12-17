# NIST CAVP SHA-3 / SHAKE vector licence note

The `upstream/nist/SHA3_256ShortMsg.rsp`, `SHA3_256LongMsg.rsp`,
`SHAKE256ShortMsg.rsp`, `SHAKE256LongMsg.rsp` and `SHAKE256VariableOut.rsp`
files are the byte-oriented SHA-3/SHAKE test vectors published by the NIST
Cryptographic Algorithm Validation Program (CAVP).

- SHA-3 byte-oriented vectors:
  `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip`
  (pinned SHA-256 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`).
- SHAKE byte-oriented vectors:
  `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip`
  (pinned SHA-256 `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`).

The files are extracted unchanged from those archives by
`scripts/fetch-conformance-vectors.sh`. NIST-developed test data and software
are works of the U.S. Government and are not subject to copyright protection
in the United States (17 U.S.C. §105); NIST marks its software "as is" without
warranty. They are redistributed here as published reference vectors. NIST
does not endorse this repository or use of its vectors.
