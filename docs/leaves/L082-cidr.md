# L082-cidr

`net.cidr_is_valid`, `net.cidr_contains`, `net.cidr_intersects`, as Go's `net.ParseCIDR` and
`net.ParseIP` and OPA v1.23.0 behave. Parsing is Go's: an IPv4 octet is decimal with no leading
zero, an IPv6 group is hex with leading zeros allowed and at most one `::` standing for at least
one zero group, a trailing dotted quad is allowed, and there is no zone. `ParseCIDR` cuts at the
first `/`; a dotted quad is IPv4 and anything else that parses is IPv6, an IPv4-mapped form
included; the prefix length is decimal with leading zeros allowed (`/08` stands), at most 32 or
128. Containment and intersection are Go's `IPNet.Contains` over the masked network address,
which reads an IPv4-mapped network or address as IPv4: `::ffff:10.0.0.0/104` contains `10.1.2.3`
and intersects `10.0.0.0/8`, but a subnet test compares mask sizes first, so it does not contain
the subnet `10.0.0.0/24`, and `::/0` contains neither an IPv4 address nor an IPv4 subnet. A bare
address is not a CIDR; a malformed operand fails with `invalid CIDR address: <text>`. The module
exports `parseIP(text)` — `{bytes}`, 4 bytes for a dotted quad and 16 for IPv6, or `null` — and
`parseCIDR(text)` — `{ip, bits}`, `ip` a `{bytes}` of the masked network address whose length is
the family and `bits` the prefix length, or `null` — for the CIDR leaves below.
