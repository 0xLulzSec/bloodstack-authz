# bloodstack-authz

A formal authorization policy engine in pure Blood: RBAC with
transitive role inheritance, ABAC attribute conditions, deny-overrides
combining, obligations, and decisions that explain themselves with a
per-rule trace. Policies are built in code or parsed from strict JSON.
Evaluation is deterministic, in-process, and free of I/O and clock
reads: the caller supplies an authenticated subject, an action, a
resource snapshot, and server context, and the engine returns a
decision. Tenant isolation and attribute provenance are part of the
model, not caller convention (see below).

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

**Tenants.** Every policy, authenticated subject, resource
snapshot, and decision carries a tenant id (`[a-z0-9._-]`,
starting alphanumeric, no dot segments). `evaluate` denies before
any rule runs when the subject, resource, and policy tenants do not
all agree, and that denial carries no trace and no effective roles,
so one tenant learns nothing about another's policy. A role name
such as `admin` in one tenant therefore means nothing in another,
even if policies are accidentally merged or a foreign resource
record is handed in. Decisions record both `tenant_id` and
`policy_tenant_id` for audit.

**Provenance.** Attributes are bound to their source by type, and
each builder rejects keys outside its namespace:

- `AuthenticatedSubject` — built only by the authentication layer
  after verifying credentials; carries subject id, tenant, roles,
  and `subject.*` attributes. Empty subjects, malformed tenants,
  and wildcard/blank roles are refused.
- `ServerContext` — server-observed `env.*` facts (MFA, hour,
  network zone), built by server code, never from request input.
- `ResourceSnapshot` — a resource as loaded from the store: owning
  tenant, id, and `resource.*` attributes. Resource ids with
  traversal (`docs/../other`), empty segments, backslashes, or
  percent-encoded separators are refused.

Untrusted input has no builder that can write `subject.*`, `env.*`,
or `resource.*`, so merging user JSON into a request cannot forge
`env.mfa` or `resource.owner`. The reserved keys `subject.id`,
`subject.tenant`, `subject.roles`, `resource.id`, and
`resource.tenant` are injected by the engine from the trusted
builders and cannot be set. Builder fields are private, and
`evaluate` re-validates everything — empty subject/tenant, duplicate
attribute keys, misplaced namespaces, malformed action/resource,
and invalid policies all deny rather than being trusted, however
the request was constructed. This is type discipline against
untrusted data and accidental merges; it is not a sandbox against
the host program, whose own code can call any constructor — keep
`AuthenticatedSubject.new` behind the authentication layer.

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
let policy = Policy.new("docs", "tenant-a")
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

let roles = Vec.new<str>()
roles.push("editor")
// Only the authentication layer builds this, after verifying
// credentials; Err means the identity data itself is malformed.
let principal = match AuthenticatedSubject.new("ana", "tenant-a", roles) {
    .Ok(v) => v,
    .Err(msg) => return,
}
let refused = principal.set_attr(attr_str("subject.dept", "eng"))
let snapshot = match ResourceSnapshot.new("tenant-a", "docs/spec") {
    .Ok(v) => v,
    .Err(msg) => return,
}
let refused_resource = snapshot.set_attr(attr_bool("resource.frozen", false))
let context = ServerContext.new()
let request = Request.new(principal, "doc:read", snapshot, context)

let decision = policy.evaluate(request)
if decision.is_permit() {
    // Discharge decision.obligations, then serve the document.
}
```

Condition constructors cover the operator set: `cond_eq_str`,
`cond_eq_int`, `cond_eq_bool`, `cond_ne_str`, `cond_in`,
`cond_contains`, `cond_gt`, `cond_gte`, `cond_lt`, `cond_lte`,
`cond_prefix`, and `cond_exists`. Attributes attach with `attr_str`,
`attr_int`, `attr_bool`, and `attr_set` through the builder that owns
their namespace (`principal.set_attr`, `context.set_attr`,
`snapshot.set_attr`), each returning `""` or the refusal reason;
setting a key twice replaces its value from that same source, so a
request carries at most one value per key. Conditions may also read
the reserved keys (`subject.tenant`, `resource.tenant`, ...).

## Policies as JSON

`parse_policy_json` loads a policy document, and `policy_to_json`
writes one back. Parsing is strict: unknown or duplicate keys (at
every level, including a duplicated `tenant_id` or `effect`), wrong
types, unknown effects or operators, duplicate rule ids, empty
selectors, and a missing or malformed `tenant_id` are errors, never
silent defaults, so a policy that loads is a policy that validates.

```json
{
  "name": "docs",
  "tenant_id": "tenant-a",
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
tenant: tenant-a policy tenant: tenant-a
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
policy name, missing or malformed tenant id, duplicate or empty rule
ids, empty or malformed selectors (including bare `/*` / `:*` and
traversal in resource selectors), condition attributes outside the
`subject`/`env`/`resource` namespaces, empty obligation kinds, and
role inheritance cycles or self-inheritance. An empty list means the
policy is well-formed. `evaluate` fails closed on any problem — an
invalid policy permits nothing — and JSON-loaded policies always
validate clean. `explain()` is an internal audit surface: it names
both tenants, so do not return it verbatim to end users.

## Scope

The engine decides; the caller gathers. Authentication (the only
caller of `AuthenticatedSubject.new`), attribute collection from
trusted sources, policy storage and distribution, and obligation
discharge live with the application, which passes a complete request
in and acts on the decision that comes back. Keeping evaluation pure
makes it replayable: the same policy and request always produce the
same decision, trace included, which is what audit and testing want.
Known limits, stated plainly: decisions carry no policy version,
timestamp, or expiry, and `is_permit()` does not check that
obligations were discharged — discharge them before acting, every
time. `contains` on a string attribute is substring matching; use a
string-set attribute for membership tests.

## Development

```bash
blood test --release   # unit, negative tenant/provenance, and property tests plus property tests over generated policies
cd examples && blood run    # the example in main.blood, with explanations printed
```

Tested with Blood toolchain 0.0.28.

## License

MIT. See [LICENSE](LICENSE).
