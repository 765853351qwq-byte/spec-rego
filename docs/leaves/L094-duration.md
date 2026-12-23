# L094-duration

`time.parse_duration_ns`: Go's `time.ParseDuration` with OPA's extended `d`, `w` and `y` units (24h, 7d,
365d). Signed compound decimal segments, bare `0` is zero, fractions truncate toward zero at nanosecond
precision, exact BigInt arithmetic honouring the int64 nanosecond bounds; invalid or overflowing input is
a builtin error (`time: invalid duration "..."`), hence undefined when not strict.
