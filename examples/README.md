# Example

`main.blood` in the package root is the runnable example. It loads a
document policy from JSON — viewer read, editor write behind an MFA
condition, and a deny rule for frozen documents — then evaluates an
editor write twice: once normally, and once after the document is
frozen, where deny-overrides decides. Both decisions print their full
explanation and per-rule trace.

Run it from the package root:

```bash
cd examples && blood run
```

Expected output:

```text
decision: permit
policy: docs
subject: ana action: doc:write resource: docs/spec
effective roles: [editor, viewer]
reason: permit rule matched and no deny rule matched
matched permit rules: editor-write
matched deny rules: (none)
obligations: log:write, notify:owner
trace:
  [permit] viewer-read: not applicable - action selector [doc:read] does not match doc:write
  [permit] editor-write: applicable - matched
  [deny] frozen: not applicable - condition resource.frozen eq true: resource.frozen is false, not true

decision: deny
policy: docs
subject: ana action: doc:write resource: docs/spec
effective roles: [editor, viewer]
reason: deny rule matched; deny-overrides decides
matched permit rules: editor-write
matched deny rules: frozen
obligations: log:denied-write
trace:
  [permit] viewer-read: not applicable - action selector [doc:read] does not match doc:write
  [permit] editor-write: applicable - matched
  [deny] frozen: applicable - matched
```
