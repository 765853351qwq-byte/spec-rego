# L019-virtual-docs

Virtual documents: a ref that stops above rules (a package as an object), variables in refs over the rule
tree, dynamic dispatch; registers the `extent` hook.

The extent of a rule-tree node is the object of its children's documents, recursively: a child rule set
contributes its value, a child package its own extent, and a function or an undefined rule contributes
nothing, so `data.a` over `package a.b` with `p := 1` is `{"b": {"p": 1}}` and an empty package is `{}`.

A variable segment over such a node binds each key of that extent in OPA's order and the rest of the ref
walks the child's document: `data.a[x]` over `package a.b` binds `x` to `"b"`, `data[x]` binds each
top-level package, and `data.a[x][y]` continues into the package. A bound key dispatches dynamically as
before (`data[k].p`).
