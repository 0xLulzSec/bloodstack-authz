# bloodstack-authz

A formal authorization policy engine in pure Blood: RBAC with
transitive role inheritance, ABAC attribute conditions, deny-overrides
combining, obligations, and decisions that explain themselves with a
per-rule trace. Policies are built in code or parsed from strict JSON.
Evaluation is deterministic, in-process, and free of I/O and clock
reads: the caller supplies an authenticated subject, an action, a
resource snapshot, and server context, and the engine returns a
decision. Tenant isolation and attribute provenance are part of the
model, not caller convention (see below). Decisions are bound to
the policy version that produced them, pending obligations gate
`is_permit()`, and `evaluate_at` binds a decision to a request id,
timestamp, and short expiry.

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
Operators are `eq`, `ne`, `in`, `contains`, `substring`, `gt`, `gte`,
`lt`, `lte`, `prefix`, and `exists`, over string, integer, boolean,
and string-set values. Ordered comparisons are integer-only. A
condition over an attribute the request does not carry is false for
every operator, including `ne`: absence is never evidence. A
present attribute of the wrong type is different: on a permit rule
the condition does not hold, and on a selector-matching deny rule
the deny applies anyway (fail closed, obligations and trace
included), so `resource.frozen` arriving as the string `"true"`
instead of Bool `true` cannot disable a deny and let a permit
win. Correctly typed values decide normally, and a mismatched
deny whose selectors do not match this request changes nothing.
`contains` is **set membership
only**: the attribute must be a string set holding the value as an
exact element, so a group named `notadmin` never satisfies
`contains "admin"`, and a plain string attribute never satisfies
`contains` at all. Substring matching exists only under its own
explicit name, `substring` (`cond_substring`). Empty
`contains`/`substring`/`prefix` values and empty `in` sets are
invalid policy, not vacuously true conditions. Operator and
value types must agree (`gt`/`gte`/`lt`/`lte` take integers,
`in` a string set, `contains`/`substring`/`prefix` a string,
`exists` no value): a type-mismatched condition can never hold,
which on a deny rule would silently disable the deny, so it is
invalid policy and JSON carrying it does not load. The reserved
`subject.roles` set carries the subject's *effective* roles
(held plus inherited, the same set role selectors match), so a
deny condition on an inherited role fires for inheritors too.

**Tenants.** Every policy, authenticated subject, resource
snapshot, and decision carries a tenant id (`[a-z0-9._-]`,
starting and ending alphanumeric, no dot segments — a trailing
dot/dash/underscore is what a downstream lookup normalises away,
aliasing one tenant onto another). `evaluate` denies before
any rule runs when the subject, resource, and policy tenants do not
all agree, and that denial carries no trace and no effective roles,
so one tenant learns nothing about another's policy; the policy
name, version, and fingerprint are likewise redacted on every
denial path when the tenants disagree, including a foreign
request that is also malformed. A condition on any reserved key
that can never hold for its known domain — `subject.tenant`/
`resource.tenant` against another tenant, `subject.roles`
containing a wildcard or otherwise invalid role, `subject.id`/
`resource.id` equal to a value no valid subject/resource can
carry (for example a traversal resource id) — is invalid
policy, not a silently dead guard. The same holds in selector
context: a deny on `docs/*` armed with
`eq(resource.id, "billing/...")`, an exact-selector rule whose
`ne`/`substring`/`prefix` condition excludes the one resource
it admits, or `eq(subject.roles, {admin})` under a `viewer`
role selector (a matching subject's effective roles always
contain `viewer`) can never be applicable and is refused;
conditions that can hold there, and type-mismatched values
that fail closed at runtime, stay valid. A role name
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
  traversal (`docs/../other`), empty segments, backslashes,
  percent-encoded bytes (any `%XX`: separator/dot forms,
  double-encoded `%252e`/`%252f` a twice-decoding downstream
  would collapse, and `%00`/`%20` decoding into the control/space
  refused raw), unicode separator/dot lookalikes (fullwidth
  `／`/`．`, fraction slash, one-dot leader), or fullwidth
  compatibility spellings of the identifier itself are refused;
  subject, role, action, and request ids likewise refuse
  fullwidth forms and percent-encoding, which a normalising
  downstream would fold onto the ASCII identifier a deny
  selector names. Cyrillic/Greek letters that render as a
  Latin letter (a Cyrillic-a `admin`, a Greek-omicron `docs`)
  and decomposed spellings (NFD combining marks, Hangul jamo,
  variation selectors, Ohm/Angstrom/Kelvin signs) are refused
  the same way, in policy names and rule ids too; ordinary
  non-ASCII text (precomposed accents, CJK, non-lookalike
  Cyrillic/Greek) and a bare percent sign still load. This is
  a named confusable set, not a whole-script ban or a full
  UTS #39 skeleton.

Untrusted input has no builder that can write `subject.*`, `env.*`,
or `resource.*`, so merging user JSON into a request cannot forge
`env.mfa` or `resource.owner`. The reserved keys `subject.id`,
`subject.tenant`, `subject.roles`, `resource.id`, and
`resource.tenant` are injected by the engine from the trusted
builders and cannot be set, and neither can their
mass-assignment spellings (`subject.tenant_id`,
`subject.role`, `subject.is_admin`, `resource.tenant_id`,
`env.role`, and separator variants such as `tenant-id` or
`tenant.id` a downstream mapper folds onto the same field);
a condition on such an alias is invalid policy — name the
reserved key. Ordinary attributes that merely resemble them
(`subject.tenant_name`, `subject.role_title`,
`resource.owner_id`) still load. A reserved, privileged-alias,
misplaced-namespace, duplicated (including a duplicate in the
owning source, which no misplaced copy in another source can
rescue), or malformed key smuggled into a hand-built source
list is dropped by `Request.attrs()`/`get_attr` rather than
reported ahead of the owning source's value (an `env.mfa`
planted in the subject list never outranks the server
context). Builder and decision fields are
private with read-only accessors (`decision.effect()`,
`decision.obligations()`, `decision.expires_at()`, ...), and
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
deduplicated by kind and detail. Pending obligations **gate** the
decision: `decision.is_permit()` is false while any obligation is
undischarged, even when the effect is Permit. The caller performs
each obligation and records it by name with
`decision.discharge(kind, detail)` (unknown or already-discharged
obligations are an error and change nothing; there is no
discharge-all). Only then does `is_permit()` pass. An obligation
that cannot be discharged means the action does not proceed, and
discharging a Deny's obligations never turns it into a Permit.

**Decision binding.** Every policy carries a version
(`Policy.new_with_version`, `policy.set_version`, JSON `"version"`,
default 1; bump it on every policy change — `set_version` refuses
any decrease, so a rollback cannot resurrect superseded
decisions; a real rollback is a new higher version with old
rules) and every decision records `policy_version` plus a `policy_fingerprint` of the exact
policy evaluated, so a decision from policy v1 is recognisably
stale once v2 is active — and so is one from a same-version policy
whose rules changed without a bump. The fingerprint is SHA-256
(lowercase hex) over a canonical rendering: rule, selector,
condition, obligation, role-edge, and set-element order and
duplicates do not matter, because none of them change what the
policy decides; string bytes are hashed exactly as matched (no
trimming, no Unicode normalisation). The fingerprint binds
decision semantics, not document bytes: whitespace, key order,
string escape forms (`\u0069` for `i`), `-0` for `0`, and an
empty `roles` object fingerprint as the policy they decide as,
so do not use it as a raw-document hash. Shapes that would alias
a different policy onto a valid one's fingerprint — duplicate
rule ids, an `exists` condition carrying a value — have no
fingerprint (`""`), and neither does a policy whose canonical
form exceeds `max_canonical_policy_bytes()` (4 MB);
`policy_to_json` likewise returns `""` instead of emitting a
lossy or unbounded document. `policy.evaluate_at(request,
Evaluation.new(request_id, evaluated_at, ttl_seconds))` additionally
binds the decision to a request id and a short expiry
(`expires_at = evaluated_at + ttl_seconds`, ttl capped at
`max_decision_ttl_seconds()` = 3600; timestamps are caller-supplied
unix seconds, the engine reads no clock). A time-bound decision is
actionable only through `decision.is_permit_at(now)` (permit effect,
obligations discharged, `evaluated_at <= now < expires_at`) or
`decision.is_permit_for(policy, now)` (additionally: issued by
exactly the currently active policy, and the decision's own
tenant equal to that policy's tenant) — plain `is_permit()` refuses
time-bound and half-timed decisions (a cleared expiry never turns
a bound permit into a plain one) so expiry and version cannot be
skipped by checking the wrong predicate, and a validity window
longer than the ttl cap is never fresh. A malformed binding (empty request
id, non-positive timestamp or ttl, ttl over the cap) denies.
Plain `evaluate` remains for pure/replay use: it records version
and fingerprint but no timestamp, and such a decision is never
fresh under `is_permit_at`.

## Signed decisions

A decision that crosses a trust boundary — another service, a
queue, a stored record handed back later — should be signed.
`decision.sign(key_id, key)` returns a `SignedDecision` carrying
an HMAC-SHA256 signature (`std.crypto.hmac_sha256`) over a
canonical, length-prefixed payload (`decision.signing_payload(key_id)`
shows the exact bytes) covering every decision field: effect,
reason, policy name/tenant/version/fingerprint, request id,
evaluation and expiry, subject, action, resource, effective
roles, matched rules, pending and discharged obligations, and
the trace, under a domain header naming the format version,
algorithm, and key id. The signature string is
`v1:<key_id>:<lowercase hex>`. Clearing a pending obligation,
moving it to discharged, extending expiry, swapping
subject/action/resource/tenant, or editing the trace after
signing fails verification, however the fields were reached —
Blood 0.0.28 does not enforce field privacy, so the signature,
not the private fields, is the barrier. List order is part of
the payload; reordering is a different signed statement.

Only a time-bound, internally consistent decision is signable: a
request id, a positive evaluation time, an expiry within
`max_decision_ttl_seconds()`, valid tenant/subject/action/
resource, a named policy at version >= 1 with a fingerprint,
an effect that agrees with the matched rules, a matched rule
only alongside a non-empty effective-role list, and — when a
trace is present — a trace whose applicable entries are exactly
the matched rules. Untimed
decisions, tenant-mismatch denials (policy identity redacted),
and malformed-binding denials are refused. Discharge obligations
before signing the decision that will be acted on: discharging
after signing invalidates the signature, by design, and a signed
permit with obligations still pending verifies as authentic but
is not actionable.

Verification is fail-closed and constant-time
(`std.crypto.ct_eq`): `signed.verify(key_id, key)`,
`signed.is_permit_at(key_id, key, now)`,
`signed.is_permit_for(key_id, key, policy, now)`, and the full
cross-boundary gate `signed.is_permit_bound(key_id, key, policy,
expectation)`, where `DecisionExpectation.new(request_id,
subject, action, resource, now)` (optionally
`.with_not_before(floor)`) must match the decision exactly, the
policy must be the currently active one, `now` must be inside
the validity window, and neither `now` nor the decision's
evaluation time may be below the verifier's monotonic floor —
so a clock rolled back inside the window, or a permit replayed
onto another request, subject, action, or resource, is refused.
Transport the decision fields and signature together and rebuild
with `SignedDecision.from_parts(decision, key_id, signature)`,
which checks nothing by itself; verify before acting, every
time. Malformed keys, key ids, signatures (uppercase hex, extra
segments, whitespace, another version), and inconsistent
decisions all fail closed.

The key is caller-supplied raw bytes, at least
`min_signing_key_bytes()` (32) and at most
`max_signing_key_bytes()` (512) of CSPRNG/KMS material; a
key with fewer than nine distinct byte values (all-zero,
`"aaaa..."`, 31 repeated bytes plus one other, an `"ab"`
repeat, a repeated password) is refused as a placeholder
pattern — a placeholder screen, not an entropy proof — and
the key id (`[A-Za-z0-9._-]`, 1-64 chars,
starting and ending alphanumeric so a downstream lookup cannot
normalise it onto another epoch) names the rotation epoch and
is required at verification: the same key bytes under a new key
id produce a different signature, and an old signature never
verifies under the new id. The expectation can also name the
tenant being served — `DecisionExpectation.new_with_tenant(...)`
or `.with_tenant_id(tenant)` — and a stated tenant must match
the decision and the active policy exactly, so a verifier
handed the wrong tenant's policy object is refused instead of
serving that tenant's permit; an expectation without a tenant
keeps the earlier behaviour where the active policy alone
binds it. Either way, pass the verifier's own tenant's current
policy, never a policy object supplied by the presenter. The
unsigned `decision.is_permit_bound(policy, expectation)` runs
the same expectation, tenant, floor, freshness, and
active-policy checks without a signature — a consistency gate,
not a forgery barrier. Persist the `not_before`
floor monotonically across restarts; a floor at exactly
`evaluated_at` still passes, so the floor stops rollback, not
replay. HMAC is symmetric: every verifier
holding the key can also sign, so give the key only to services
trusted to issue decisions and never reuse a key from another
protocol. Signing does not make a decision single-use: within
its window a signed, discharged permit can be presented again
for the same bound request, and `is_permit_bound` passes every
time. If acting twice would matter, gate on the spent-request
store instead:

```blood
let store = SpentRequestStore.with_default_capacity()
if store.claim_signed_permit(signed, key_id, key, policy, expectation) {
    // Act now; this request id cannot claim again.
}
```

`claim_signed_permit` runs the full bound check first — a
tampered, expired, wrong-expectation, wrong-tenant, or
obligation-pending presentation records nothing and cannot
burn the legitimate claim — then claims tenant + request id
until `expires_at`. The identical permit, a copy re-signed
under another key id, and a permit reissued under the same
request id with a longer window are all refused after the
first claim (a refused reissue extends the record to its own
expiry), so request ids must be unique per tenant for at least
the permit window; the same id in another tenant is a separate
record. The store is bounded (`SpentRequestStore.new(capacity)`,
at most `max_spent_requests()` 65536, default 16384): a full
store prunes expired records and otherwise refuses new claims
rather than evicting an unexpired record and reopening its
replay window. `store.prune(now)` reclaims expired records
explicitly, `store.len()` / `store.capacity()` report size,
and `store.is_spent(tenant, request_id, now)` is advisory only
(true also for malformed input or a rolled-back clock, where
"not spent" cannot be proven) — never act on `!is_spent`
followed by a separate claim. Raw `store.claim(tenant,
request_id, expires_at, now)` is the same record for
already-verified requests; it refuses malformed ids,
non-positive or rolled-back `now`, and expiries beyond
`max_decision_ttl_seconds()`. Claims and prunes carry a
monotonic floor: a `now` below the highest already observed
fails closed, pruning with a future `now` raises the floor so
it cannot reopen spent requests, and a refused duplicate
claim raises the floor to its (verified) `now` too, so a
replay presentation cannot be followed by a clock rollback
that lets another permit claim in a window already passed;
malformed or unverified presentations raise nothing and
cannot poison the floor. One authoritative store
instance must guard a permit, with access serialised by the
caller: the store is a value, so a clone forks the spent set,
and separate processes or replicas need the same external
atomic record (this type models it in-process only). Unsigned
decisions keep their existing semantics; signing and the store
are purely additive.

For single-use across restarts and replicas, gate on
`DurablePermitStore` instead. It wraps the spent record with a
monotonic generation and exports the whole record as one
HMAC-signed canonical snapshot (`export_snapshot`) that the
caller persists atomically and restores with
`DurablePermitStore.import_snapshot(text, key_id, key,
min_generation, now)`. The protocol is: restore from the last
persisted snapshot, call `claim_signed_permit_durable(...)`
(which verifies, claims, and returns the new snapshot with
`claimed = true`), persist that snapshot with compare-and-swap
on the generation (replace the stored snapshot only if its
generation is still the restored one), and act only after the
persist wins. Two replicas restoring the same generation can
both claim locally, but only one CAS wins, so only one may act;
the loser discards its store, restores the winner's snapshot,
and finds the permit spent. A refused presentation that still
changed state (a duplicate extending the record or raising the
floor) returns `claimed = false` with the new snapshot to
persist the same way. Import is fail-closed: tampered,
truncated, appended, wrong-key or wrong-key-id snapshots,
non-canonical or duplicate records, a generation below
`min_generation` (rollback to a pre-claim snapshot), and a time
floor ahead of `now` (rolled-back clock) all restore nothing,
and without a restored store there is no claim. Use a snapshot
key distinct from the decision-signing key. This package is
pure (no filesystem capability), so the atomic persist itself
is the caller's store — a file rename, a conditional update, a
unique insert; what the package guarantees is the
tamper-evident, generation-monotonic record and the claim
protocol around it.

Policy storage is `PolicyStore`: one tenant's active policy,
installed only at a strictly higher version (reinstalling the
identical policy is an idempotent no-op; the same version bound
to different rules, a version rollback, a foreign tenant, and
a policy that does not validate are all refused with the active
policy untouched). Policies cross a trust boundary as signed
documents — `sign_policy(policy, key_id, key)` and
`store.install_signed_policy(text, key_id, key)`, where the MAC
covers tenant, version, fingerprint, and the exact policy JSON
and install re-derives the fingerprint from the parsed document.
The store itself exports and restores as a signed,
generation-monotonic snapshot (`export_snapshot` /
`PolicyStore.import_snapshot(text, expected_tenant, key_id, key,
min_generation)`), so a restart cannot roll back to a
superseded policy; with no active policy `store.active()` is
`.None` and the caller must deny. Rolling back to older rules
means signing a new policy at a higher version whose rules
match the old ones.

## Install

No release tag exists yet for this package (local development version 0.2.0), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as shown below.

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

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../bloodstack-authz` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "bloodstack-authz"]
    toolchain: "0.0.28"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `bloodstack-authz/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.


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
// is_permit() is false while obligations are pending: perform
// each one, record it by name, then check.
let logged = decision.discharge("log", "access")
if decision.is_permit() {
    // Serve the document.
}
// For a decision acted on after evaluation, bind it in time and
// check it against the active policy instead:
//   let bound = policy.evaluate_at(request,
//       Evaluation.new("req-42", now_unix_seconds, 60))
//   ... discharge obligations ...
//   if bound.is_permit_for(policy, now_unix_seconds) { ... }
```

Condition constructors cover the operator set: `cond_eq_str`,
`cond_eq_int`, `cond_eq_bool`, `cond_ne_str`, `cond_in`,
`cond_contains` (set membership), `cond_substring` (explicit
substring), `cond_gt`, `cond_gte`, `cond_lt`, `cond_lte`,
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
every level, including a duplicated `tenant_id`, `version`, or
`effect`, however the duplicate is escaped), wrong types
(including operator/value type mismatches and an `exists`
condition carrying a value), unknown effects or operators,
duplicate rule ids, empty selectors, a missing or malformed
`tenant_id`, a non-positive or non-integer `version` (`1.0` and
`1e3` included), lone-surrogate escapes, nesting deeper than
`max_json_depth()` (64), documents over 1 MB, and any size-cap
excess are errors, never silent defaults, so a policy that
loads is a policy that validates. `"version"` is optional and defaults to 1 for
documents written before it existed.

```json
{
  "name": "docs",
  "tenant_id": "tenant-a",
  "version": 3,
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
strings. Integers are exact i64: a value past either i64 edge,
a float or exponent form (`1.0`, `1e3`, `1e999`), and the
non-JSON `NaN`/`Infinity` forms are refused at load, never
saturated, wrapped, or truncated, and an integer past f64
precision (`9007199254740993`) round-trips exactly. Duplicate
parents in a role's inheritance list are deduplicated by the
parser (a semantic alias, same fingerprint) without paying a
per-duplicate edge scan. The `exists` operator takes no value.

## Explain and trace

Every decision records the effective roles, the matched permit and
deny rule ids, the obligations pending and discharged, the policy
version and fingerprint, the request binding, and a trace entry for
every rule: whether it was applicable, and for rules that were not,
which selector or condition failed. Trace details name the
policy side only — selectors, condition attribute and
operator — never actual or expected attribute values and never
the request's actual effective roles, action, or resource id,
so a denial cannot leak a department, owner, group set, or a
personal resource path into logs or support tickets, and
detail size stays bounded. `decision.explain_redacted()` is
the shareable form of the account (verdict, timing, policy
fingerprint, and counts only: no subject, tenant, request id,
resource, roles, obligation text, reason, or trace detail) for
returning to the decision subject or attaching to a support
ticket; `explain()` remains the internal audit surface.
Tenant-mismatch denials additionally redact the policy name,
version, and fingerprint.
`decision.explain()` renders the whole account, with every
interpolated value audit-escaped (backslash, newline, carriage
return, tab, other controls, and Unicode bidi/zero-width controls),
so a crafted subject or attribute value cannot forge an extra audit
line such as a second `decision: permit`. On hot paths,
`Evaluation.without_trace(request_id, evaluated_at, ttl_seconds)`
skips building trace strings entirely; the verdict, matched rules,
and obligations are unchanged.

```text
decision: deny
policy: docs
policy version: 3 fingerprint: 6b4c4a8e50c0eb8c3880b32373b079167b1e966b19ebd9071f6a125a2a9a1491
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
  [permit] viewer-read: not applicable - action selector [doc:read] does not match
  [permit] editor-write: applicable - matched
  [deny] frozen: applicable - matched
```

The trace is the audit surface: a denied user, a support engineer, or
a log line can point at the precise rule and condition that decided.

## Validation

`policy.validate()` returns every structural problem it finds: empty
or oversized policy name, version 0, missing or malformed tenant id,
duplicate or empty rule ids, empty or malformed selectors (including
bare `/*` / `:*`, stray wildcards such as `adm*`, and traversal in
resource selectors), condition attributes outside the
`subject`/`env`/`resource` namespaces, empty or type-mismatched
condition values, empty obligation kinds, identifiers carrying
control or invisible Unicode format characters, role inheritance
cycles or self-inheritance, and inheritance chains deeper than
`max_role_depth()` (32 edges).
Size is capped so a hostile or generated policy cannot make
evaluation, validation, or the trace grow without limit: at most
`max_rules()` (1024) rules, `max_conditions_per_rule()` (64)
conditions per rule and `max_total_conditions()` (4096) in total,
`max_selectors_per_rule()` (128) selectors per kind,
`max_obligations_per_rule()` (32) obligations per rule
(`max_total_obligations()` 4096 and `max_total_selectors()` 16384
in total), and
`max_role_edges()` (1024) inheritance edges, with matching caps on
subject roles, attributes per source, and set sizes enforced by the
builders and the JSON parser. Role closure, cycle/depth
validation, and role-selector matching are linear in edges and
roles (adjacency maps and a seen set), so a diamond inheritance
graph costs its edges, never its exponentially many paths. The
public `policy.effective_roles(roles)` helper fails closed the
same way: a cyclic, self-looping, over-depth, or invalid-role
graph yields no roles, never a partial closure. Building edges
one `policy.inherit(role, parent)` call at a time deduplicates
by scanning the edge list (O(edges) per call; a cached index
cannot be trusted while `role_edges` is a public mutable
field), so generated policies should use
`policy.inherit_many(edges)`, which deduplicates against the
current edges and within the batch in O(existing + batch),
preserves first-occurrence order (same edges and fingerprint
as sequential `inherit`), and refuses an invalid or over-cap
batch atomically with a reason string. An oversized
policy is invalid and
permits nothing; it is never truncated into a smaller policy, and
validation stops at the cap instead of walking the whole document.
An empty problem list means the policy is well-formed. `evaluate`
fails closed on any problem — an invalid policy permits nothing —
and JSON-loaded policies always validate clean. `explain()` is an
internal audit surface: it names both tenants, so do not return it
verbatim to end users.

## Scope

The engine decides; the caller gathers. Authentication (the only
caller of `AuthenticatedSubject.new`), attribute collection from
trusted sources, policy storage and distribution, and obligation
discharge live with the application, which passes a complete request
in and acts on the decision that comes back. Keeping evaluation pure
makes it replayable: the same policy and request always produce the
same decision, trace included, which is what audit and testing want.
Known limits, stated plainly: the policy fingerprint is a
change-detection hash, not a cryptographic signature — it detects
staleness and policy drift, not forgery by host code that can
rewrite a decision; `Decision.sign` (below) is the forgery
barrier for decisions crossing a trust boundary. Blood 0.0.28
does not enforce field privacy across packages (verified from a
separate package), so private builder/decision fields are API
discipline, not a barrier: host code can literal-build a subject
or decision — never deserialise an unsigned decision from
untrusted input and act on it. Expiry is only as honest as the
caller-supplied `now`: the engine reads no clock, so a
rolled-back clock that stays inside `[evaluated_at, expires_at)`
cannot be detected statelessly; pass a monotonic server time,
keep TTLs short, and use the `not_before` floor in
`is_permit_bound` with a persisted monotonic watermark. A signed
permit is not single-use by itself: gate on
`SpentRequestStore.claim_signed_permit` if acting twice would
matter, with one authoritative store instance per permit
population — a cloned store forks the spent set, and replicas
need an external atomic record.
Discharging an obligation is the caller's
attestation that it performed it; the engine gates on the record,
it cannot perform a step-up or redaction itself. Decisions are
values: two clones can each discharge, so single-use is always
the spent-request claim, signed or not.
Plain `evaluate`
decisions carry no timestamp or expiry, so prefer `evaluate_at`
with `is_permit_for` for anything acted on after the moment of
evaluation. Policies larger than the caps above must be split or
the caps raised deliberately in code, never bypassed at runtime.

## Development

```bash
blood test --release   # 126 tests: unit, negative tenant/provenance/obligation/expiry/escape/cap, differential hardening (role depth/cycles, discharge forgery, fingerprint canonicalisation, clock rollback, JSON duplicates/depth/surrogates, deny-overrides bypass, expectation tenant binding, trace PII redaction, numeric overflow/NaN-like forms, duplicate role parents, signed-permit single-use spent store, inherit_many, duplicate-claim time floor, near-placeholder signing keys, separator-bearing role edges, misplaced-attr provenance, dead reserved conditions, fullwidth/percent identifier aliasing), and property tests over generated policies
cd examples && blood run    # the example in main.blood, with explanations printed
```

Tested with Blood toolchain 0.0.28.

## License

MIT. See [LICENSE](LICENSE).
