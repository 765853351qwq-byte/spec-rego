# L072-uri

`uri.parse`, `uri.is_valid`, as Go's `net/url.Parse` and OPA v1.23.0 behave. `uri.parse` answers an
object of the non-empty components `scheme` (lowercased), `hostname`, `port`, `path` (decoded),
`raw_path`, `raw_query` (as written) and `fragment` (decoded); the opaque part (`mailto:…`) and the
userinfo are validated but are not components, and `uri.parse("")` is `{}`. `raw_path` is Go's
`URL.RawPath`, or the path itself when Go leaves `RawPath` empty, so `%21` stands as `!` while
`%2F` stays escaped. The authority follows Go's current rules: a bracketed host must be an IP
literal (an optional `%25` zone allowed, an IPv4 literal refused), a `%`-escape in a host may only
spell a non-ASCII byte or `%` itself, http/https hosts carry no second colon before the port, and
a port is ASCII digits only. Decoded bytes become a string as Go reads them, each invalid UTF-8
byte one U+FFFD. A failure is Go's `url.Error` text, `parse "<url>": <reason>`, quoting the part
before `#` except for a bad fragment escape. `uri.is_valid` is a non-empty string that
`url.Parse` accepts, relative references and opaque URIs included.
