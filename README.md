# bloodstack-authz

A formal authorization policy engine in pure Blood: RBAC with
transitive role inheritance, ABAC attribute conditions, deny-overrides
combining, obligations, and decisions that explain themselves with a
per-rule trace. Policies are built in code or parsed from strict JSON.
Evaluation is deterministic, in-process, and free of I/O and clock
reads: the caller supplies the subject, action, resource, and every
attribute, and the engine returns a decision.

## Semantics

A **rule** has an id, an effect (`permit` or `deny`), role, action,
and resource selectors, a list of attribute conditions, and a list of
obligations. A rule is **applicable** to a request when:

- one of its role selectors matches one of the subject's *effective
  roles* — the subject's roles closed under inheritance, so
  `admin → editor → viewer` gives an admin all three;
- one of its action selectors matches the action;
- one of its resource selectors matches the resource; and
- every condition holds.

Selectors match exactly, by `*` for anything, or by a trailing `/*`
or `:*` segment wildcard matched as a prefix (`docs/*` matches
`docs/a/b`, `doc:*` matches `doc:read`). An empty selector matches
nothing: a rule grants only what it names.

Combining is **deny-overrides**, stated once and used everywhere:

```text
D = applicable deny rules, P = applicable permit rules
D non-empty  -> Deny
P non-empty  -> Permit
otherwise    -> Deny        (default deny)
```

Three consequences follow, and the property tests pin each one down
over hundreds of generated policies and requests:

- a matched deny rule always wins over every permit rule;
- a Permit always names at least one matched permit rule — there is
  no permit without a rule;
- rule order never changes the effect, and adding a deny rule never
  turns a Deny into a Permit.

**Conditions** read attributes the caller attaches to the request,
under keys such as `subject.dept`, `resource.owner`, or `env.mfa`.
Operators are `eq`, `ne`, `in`, `contains`, `gt`, `gte`, `lt`, `lte`,
`prefix`, and `exists`, over string, integer, boolean, and string-set
values. Ordered comparisons are integer-only. A condition over an
attribute the request does not carry is false for every operator,
including `ne`: absence is never evidence. A type mismatch is false
the same way.

**Obligations** are instructions attached to rules — log this, redact
that field, notify the owner, require a step-up check. A decision
carries the obligations of the winning side only: deny rules for a
rule-driven Deny, permit rules for a Permit, none for a default Deny,
deduplicated by kind and detail. The caller discharges every
obligation before acting on the decision; an obligation that cannot
be discharged means the action does not proceed.

## Install

Vendor the package and add it as a path dependency in `package.blood`:

```blood
Package {
    name: "my_app"
    version: "0.1.0"
    caps: [.Stdio]
    deps: [
        Dep { name: "bloodstack_authz", source: .Path { path: "../bloodstack-authz" }, caps: [] }
    ]
}
```

The engine needs no capabilities of its own: no filesystem, network,
clock, or randomness.

## Quick start

```blood
let policy = Policy.new("docs")
policy.inherit("admin", "editor")
policy.inherit("editor", "viewer")

let read = Rule.permit("viewer-read")
read.add_role("viewer")
read.add_action("doc:read")
read.add_resource("docs/*")
read.add_obligation(Obligation.new("log", "access"))
policy.add_rule(read)

let frozen = Rule.deny("frozen")
frozen.add_role("*")
frozen.add_action("doc:write")
frozen.add_resource("docs/*")
frozen.add_condition(cond_eq_bool("resource.frozen", true))
policy.add_rule(frozen)

let request = Request.new("ana", "doc:read", "docs/spec")
request.add_role("editor")
request.set_attr(attr_str("subject.dept", "eng"))
request.set_attr(attr_bool("resource.frozen", false))

let decision = policy.evaluate(request)
if decision.is_permit() {
    // Discharge decision.obligations, then serve the document.
}
```

Condition constructors cover the operator set: `cond_eq_str`,
`cond_eq_int`, `cond_eq_bool`, `cond_ne_str`, `cond_in`,
`cond_contains`, `cond_gt`, `cond_gte`, `cond_lt`, `cond_lte`,
`cond_prefix`, and `cond_exists`. Attributes attach with `attr_str`,
`attr_int`, `attr_bool`, and `attr_set`; setting a key twice replaces
its value, so a request carries at most one value per key.

## Policies as JSON

`parse_policy_json` loads a policy document, and `policy_to_json`
writes one back. Parsing is strict: unknown keys, wrong types,
unknown effects or operators, duplicate rule ids, and empty selectors
are errors, never silent defaults, so a policy that loads is a policy
that validates.

```json
{
  "name": "docs",
  "roles": { "admin": ["editor"], "editor": ["viewer"] },
  "rules": [
    {
      "id": "editor-write",
      "effect": "permit",
      "roles": ["editor"],
      "actions": ["doc:write"],
      "resources": ["docs/*"],
      "conditions": [{ "attr": "env.mfa", "op": "eq", "value": true }],
      "obligations": [
        { "kind": "log", "detail": "write" },
        { "kind": "notify", "detail": "owner" }
      ]
    },
    {
      "id": "frozen",
      "effect": "deny",
      "roles": ["*"],
      "actions": ["doc:write"],
      "resources": ["docs/*"],
      "conditions": [{ "attr": "resource.frozen", "op": "eq", "value": true }],
      "obligations": [{ "kind": "log", "detail": "denied-write" }]
    }
  ]
}
```

Condition values are strings, integers, booleans, or arrays of
strings. The `exists` operator takes no value.

## Explain and trace

Every decision records the effective roles, the matched permit and
deny rule ids, the obligations, and a trace entry for every rule:
whether it was applicable, and for rules that were not, exactly which
selector or condition failed and with what values. `decision.explain()`
renders the whole account:

```text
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

The trace is the audit surface: a denied user, a support engineer, or
a log line can point at the precise rule and condition that decided.

## Validation

`policy.validate()` returns every structural problem it finds: empty
policy name, duplicate or empty rule ids, empty selectors, empty
condition attributes, empty obligation kinds, and role inheritance
cycles or self-inheritance. An empty list means the policy is
well-formed. Evaluation is safe without it — empty selectors match
nothing and role closure terminates on cycles — but a policy worth
trusting validates clean, and JSON-loaded policies always do.

## Scope

The engine decides; the caller gathers. Authentication, attribute
collection, policy storage and distribution, and obligation discharge
live with the application, which passes a complete request in and
acts on the decision that comes back. Keeping evaluation pure makes
it replayable: the same policy and request always produce the same
decision, trace included, which is what audit and testing want.

## Development

```bash
blood test   # unit tests plus property tests over generated policies
cd examples && blood run    # the example in main.blood, with explanations printed
```

Tested with Blood toolchain 0.0.28.

## License

MIT. See [LICENSE](LICENSE).
