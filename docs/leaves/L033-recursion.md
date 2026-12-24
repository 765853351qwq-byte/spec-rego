# L033-recursion

Registers the `recursion` compile stage. Builds the rule dependency graph from data refs in
each rule (a non-ground segment makes a may-be edge, explained as OPA explains it) and reports
the first cycle found, of any length, as `rego_recursion_error`:
`rule data.t.p is recursive: data.t.p -> data.t.q -> data.t.p`.
