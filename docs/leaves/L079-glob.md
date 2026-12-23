# L079-glob

`glob.match(pattern, delimiters, match)` and `glob.quote_meta(pattern)`, as OPA v1.23.0 and gobwas/glob
behave. Delimiters `null` means none, `[]` means the default `['.']`, and otherwise each element must be a
single rune, else `glob.match: operand 2 must be array of runes but got array containing <type>`
(eval_type_error).

In a pattern, `*` matches any run of non-delimiter characters, `**` any run including delimiters (it is not
a globstar: `a/**/b` does not match `a/b`), and `?` one non-delimiter character. `[...]` matches one
character from a list (`[abc]`) or a single range (`[a-c]`), negated by a leading `!`; `^` is an ordinary
list character, and classes are not stopped by delimiters. A class is a list or one range, never both:
`[ab-c]` is the list `a`, `b`, `-`, `c`, while `[a-cx]` is an error. `{a,b}` matches one alternative, which
may be empty or nested, and an unclosed `{` is accepted at the end of the pattern. `\c` is the literal `c`,
a trailing `\` is dropped, and `]`, `}` and `,` outside their constructs are literal.

A malformed pattern is an eval_builtin_error in gobwas's words: `unexpected end of input` (an unclosed
class), `expected close range character`, `could not parse range` (`[]`, `[!]`), or
`hi character '<hi>' should be greater than lo '<lo>'` when a range is reversed.

`glob.quote_meta` backslash-escapes the meta characters `* ? [ ] { } \` and leaves everything else,
including `,`, `!`, `-` and `.`, as it stands.
