# L081-semver

`semver.is_valid`, `semver.compare`.

Strict SemVer 2.0.0: `MAJOR.MINOR.PATCH` with no leading zeros, an optional hyphenated pre-release
of dot-separated identifiers (numeric ones without leading zeros), and optional build metadata
(leading zeros allowed, ignored in precedence). `semver.is_valid` answers false for a non-string;
`semver.compare` answers -1, 0 or 1 by SemVer precedence (a release outranks its pre-releases,
numeric identifiers rank below alphanumeric ones) and fails on an invalid operand with
`operand <n>: string "..." is not a valid SemVer`. Core numbers compare as BigInt.
