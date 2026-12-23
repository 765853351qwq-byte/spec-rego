# L080-units

`units.parse`, `units.parse_bytes`.

A signed decimal amount (integer, fraction, or scientific notation) with an optional unit suffix.
Decimal suffixes scale by powers of 1000 (`k`/`K`, `M`, `G`, `T`, `P`, `E`; `units.parse` also takes
`m` for milli, `n` and `u`), binary suffixes by powers of 1024 (`Ki`, `Mi`, `Gi`, `Ti`, `Pi`, `Ei`,
any case). `units.parse_bytes` lowercases first, allows a trailing `b`, reads `m` as mega, and
truncates to whole bytes; `units.parse` keeps the exact value (`1.1Ki` is 1126.4, `500m` is 0.5).
Quotes around the string are removed, spaces are refused, and arithmetic is exact decimal, so
`0.0005K` is exactly 0.5. Failures are OPA's: `no amount provided` / `no byte amount provided`,
`could not parse amount to a number`, `spaces not allowed in resource strings`, and
`exponent too large` past an expanded form of 40000 digits.
