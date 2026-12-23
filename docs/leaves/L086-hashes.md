# L086-hashes

`crypto.md5`, `crypto.sha1`, `crypto.sha256`; exports `digest(algorithm, bytes)`.

Each builtin hashes the string's UTF-8 bytes and answers the digest in lowercase hex, as OPA does (Go's
`crypto/md5`, `crypto/sha1` and `crypto/sha256` with `hex.EncodeToString`). A non-string operand is an
`eval_type_error` naming operand 1.

The digests are plain JavaScript from RFC 1321 (MD5) and FIPS 180-4 (SHA-1, SHA-256): 64-byte blocks, the
message padded with a 1 bit, zeros and its bit length in 64 bits — little-endian for MD5, big-endian for the
SHA family. Words are unsigned 32-bit numbers, additions cut back with `>>> 0`. The constant tables are the
standards' own: MD5's K is `floor(abs(sin(i + 1)) * 2^32)`, SHA-256's K and initial state are the fractional
parts of the cube and square roots of the first primes, times 2^32. `digest(algorithm, bytes)` answers the
raw digest as a `Uint8Array` for `md5`, `sha1` or `sha256`, and throws a `RangeError` for any other
algorithm.
