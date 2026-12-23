# L071-urlquery

`urlquery.encode`, `urlquery.decode`, `urlquery.encode_object` and `urlquery.decode_object`, as Go's
`net/url` (QueryEscape, QueryUnescape, Values.Encode, ParseQuery) and OPA v1.23.0 behave: space is `+`,
`[A-Za-z0-9-_.~]` stand, other UTF-8 bytes are `%XX`; bad escapes fail with `invalid URL escape "%xx"`;
decoded invalid UTF-8 bytes become U+FFFD each. `encode_object` sorts keys and repeats array/set values;
`decode_object` groups values per key in order, a part without `=` has value `''`, and a semicolon is an
error.
