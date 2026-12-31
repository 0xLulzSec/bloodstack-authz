# Example

`main.blood` is the runnable example. It loads a tenant-scoped
document policy (version 3) from JSON — viewer read, editor write
behind an MFA condition, and a deny rule for frozen documents —
then evaluates an editor write time-bound with `evaluate_at`,
discharging its obligations by name and checking
`is_permit_for(policy, now)` before acting, the same write once the
document is frozen (deny-overrides decides), and finally an admin
of another tenant against this tenant's policy (tenant isolation
denies before any rule runs, with no trace leaked). Every decision
prints its full explanation, including policy version, fingerprint,
request id, and expiry.

Run it from the package root:

```bash
cd examples && blood run --release
```

Expected output:

```text
decision: permit
policy: docs
policy version: 3 fingerprint: 289138804-775714587
tenant: tenant-a policy tenant: tenant-a
request: example-write evaluated_at: 1700000000 expires_at: 1700000060
subject: ana action: doc:write resource: docs/spec
effective roles: [editor, viewer]
reason: permit rule matched and no deny rule matched
matched permit rules: editor-write
matched deny rules: (none)
obligations: (none)
discharged obligations: log:write, notify:owner
trace:
  [permit] viewer-read: not applicable - action selector [doc:read] does not match doc:write
  [permit] editor-write: applicable - matched
  [deny] frozen: not applicable - condition resource.frozen eq true: resource.frozen is false, not true

decision: deny
policy: docs
policy version: 3 fingerprint: 289138804-775714587
tenant: tenant-a policy tenant: tenant-a
request: example-frozen evaluated_at: 1700000000 expires_at: 1700000060
subject: ana action: doc:write resource: docs/spec
effective roles: [editor, viewer]
reason: deny rule matched; deny-overrides decides
matched permit rules: editor-write
matched deny rules: frozen
obligations: log:denied-write
discharged obligations: (none)
trace:
  [permit] viewer-read: not applicable - action selector [doc:read] does not match doc:write
  [permit] editor-write: applicable - matched
  [deny] frozen: applicable - matched

decision: deny
policy: docs
policy version: 3 fingerprint: 289138804-775714587
tenant: tenant-b policy tenant: tenant-a
request: example-foreign evaluated_at: 1700000000 expires_at: 1700000060
subject: mallory action: doc:read resource: docs/spec
effective roles: []
reason: tenant mismatch; default deny
matched permit rules: (none)
matched deny rules: (none)
obligations: (none)
discharged obligations: (none)
trace:
```
