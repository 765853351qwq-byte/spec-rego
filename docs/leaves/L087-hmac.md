# L087-hmac

`crypto.hmac.md5`, `crypto.hmac.sha1`, `crypto.hmac.sha256`, `crypto.hmac.sha512`, `crypto.hmac.equal`;
exports `hmac(algorithm, key, message)`.

As in OPA, each MAC builtin takes the message first and the key second, both strings read as UTF-8 bytes, and
answers the MAC in lowercase hex. A non-string operand is an `eval_type_error` naming its position. MD5,
SHA-1 and SHA-256 come from L086's `digest`; SHA-512 is written out from FIPS 180-4 with BigInt 64-bit words
masked back to 64 bits after every addition, its K table and initial state the fractional parts of the cube
and square roots of the first primes, times 2^64. A key longer than the algorithm's block size (64 bytes, 128
for SHA-512) is hashed first; a shorter one is zero-padded, then XORed with the inner and outer pads.

`hmac(algorithm, key, message)` answers the raw MAC as a `Uint8Array` — note the key comes before the
message here, unlike the builtins — for `md5`, `sha1`, `sha256`, `sha512`, and also `sha384` (the SHA-512
compression with its own initial state and a 48-byte answer, for the JWT leaf below); any other algorithm
throws a `RangeError`. `crypto.hmac.equal` hex-decodes both operands as Go's `encoding/hex` does — a failure
is an `eval_builtin_error` in Go's words, such as `encoding/hex: invalid byte: U+007A 'z'` or
`encoding/hex: odd length hex string` — and compares the bytes without an early exit, as Go's `hmac.Equal`
does; different lengths are simply unequal, and upper- and lowercase hex of the same bytes are equal.
