# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

### Added

- Durable single-use permits: DurablePermitStore wraps the
  spent-request record with a monotonic generation and a
  signed canonical snapshot (export_snapshot / import_snapshot)
  plus claim_signed_permit_durable, so a permit claimed before
  a restart is still spent after it, a rolled-back pre-claim
  snapshot is refused by generation floor, and two replicas
  racing the same permit produce exactly one compare-and-swap
  winner. Tampered, truncated, wrong-key, and clock-rolled-back
  snapshots restore nothing (fail-closed).
- PolicyStore: real policy storage with monotonic-version
  install (same-version rebinding and rollback refused),
  signed policy documents (sign_policy /
  install_signed_policy), and signed generation-monotonic
  store snapshots for restart-safe restore.
- Branch integration repair: restored the r7-r9 hardening tree
  that an older snapshot had overwritten on hardening/qc-pass
  (15 tests and the alias/provenance guards), re-applied the
  AUTHZ-01..04 hardening on top (pattern-root coverage, /* action
  selectors, query/fragment resource delimiters, DEL escaping
  in JSON), and merged main (Blood 0.0.29 pin, checksum-verified
  CI with pinned checkout).

## [0.2.1] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.2.0] - 2027-01-01

- Audit verification (2026-12-31 report): `exists` with a value
  (`"value": false` in JSON or a hand-built non-true value) and
  operator/value type mismatches are refused at parse/validate
  time and fail closed at evaluate time, so a deny rule can
  never be silently dead; UTF-8 escaping, pattern matching, and
  JSON round-trip are pinned by a consolidated audit regression
  test (no mid-character slicing).

### Added

- Differential hardening round 9 (authz differential): a
  reserved condition that can never hold in its rule's
  selector context is invalid policy, extending round 8's
  domain check — a deny on `docs/*` armed with
  `eq(resource.id, "billing/...")` (or a disjoint
  prefix/in-set), an exact-selector rule whose
  `ne`/`substring`/`prefix` condition excludes the one
  resource it admits, and `eq(subject.roles, {admin})`
  under a `viewer` role selector were silently dead guards;
  conditions that can hold there and type-mismatched values
  (deny fails closed at runtime) stay valid. Subject, role,
  action, resource, and request ids, policy names, and rule
  ids refuse Cyrillic/Greek Latin-lookalike letters and
  decomposed spellings (NFD combining marks, Hangul jamo,
  variation selectors, Ohm/Angstrom/Kelvin signs) that a
  reader or normalising downstream folds onto the
  Latin/NFC identifier a deny selector names; precomposed
  accents, CJK, and non-lookalike Cyrillic/Greek still load
  (a named confusable set, not a whole-script ban or a full
  UTS #39 skeleton). The mass-assignment spellings of the
  reserved keys (`subject.tenant_id`, `subject.role`,
  `subject.is_admin`, `resource.tenant_id`, `env.role`, and
  separator variants such as `tenant-id`/`tenant.id`) are
  refused by the builders, dropped by
  `Request.attrs()`/`get_attr`, and invalid as condition
  attributes, while `subject.tenant_name`,
  `subject.role_title`, and `resource.owner_id` still load.
  Cross-source duplicate attributes were probed and already
  refused/dropped (a misplaced copy never outranks or
  rescues the owning source); a regression test pins it.
  Five named negative tests pin each refusal (126 -> 131).

- Differential hardening round 8 (authz differential):
  `Request.attrs()`/`get_attr` now drop every provenance
  violation smuggled into a hand-built source list, not only
  reserved keys — a misplaced-namespace attribute (an
  `env.mfa` planted in the subject list), a duplicated key
  (neither copy is reported), a malformed key, an oversized
  value, or an oversized source list is never reported ahead
  of the owning source's value, matching evaluate's denial.
  A condition on any reserved key that can never hold for
  its known domain is invalid policy, extending the round-7
  tenant check: `contains(subject.roles, "*")` (or any
  invalid role, or an eq role set no valid effective set can
  equal), `eq(resource.id, traversal)`, `eq(subject.id, "")`,
  an in-set with no valid candidate, and prefix/substring
  needles carrying characters no valid identifier carries
  are refused instead of silently dead denies; conditions
  that can hold (including a `".."` substring inside one
  segment) and type-mismatched values (deny fails closed at
  runtime) stay valid. Subject, role, action, resource, and
  request ids refuse fullwidth compatibility forms and
  percent-encoded bytes (`%XX`, not only encoded
  separator/dot), which a normalising downstream folds onto
  the ASCII identifier a deny selector names; ordinary
  non-ASCII text and a bare percent sign still load. Three
  named negative tests pin each refusal (123 -> 126).

- Differential hardening round 7 (tenant/provenance/replay
  follow-up): policy identity (name, version, fingerprint) is
  now redacted on every denial path when the tenants disagree,
  not only the tenant-mismatch branch, so a foreign tenant
  sending a malformed action or binding learns nothing about
  the policy; `Decision.is_current_for` (and therefore the
  unsigned `is_permit_for`/`is_permit_bound` gates) refuses a
  decision whose own tenant differs from the policy tenant it
  names; a half-timed decision (expiry cleared) is no longer a
  plain `is_permit()`, and a validity window past
  `max_decision_ttl_seconds()` is never fresh; tenant ids must
  end alphanumeric (trailing dot/dash/underscore aliasing);
  resource ids and selectors refuse unicode separator/dot
  lookalikes a normalising downstream collapses into traversal;
  `Request.attrs()`/`get_attr` drop reserved keys smuggled into
  hand-built source lists instead of reporting them ahead of
  the engine-injected values; and a condition on the reserved
  tenant keys that can never hold for the policy's tenant is
  invalid policy instead of a silently dead deny. Seven named
  negative tests pin each refusal (116 -> 123).

- Differential hardening round 7: a refused duplicate claim
  on `SpentRequestStore` now raises the monotonic time floor
  to its `now` (extension or not), so a verified replay
  presentation followed by a clock rollback cannot let a
  different permit claim in a window that has already passed;
  malformed/unverified presentations still record and raise
  nothing. Signing keys with fewer than nine distinct byte
  values are refused at sign and verify as placeholder
  patterns (31 repeated bytes plus one other, an `"ab"`
  repeat, a repeated password previously passed the
  repeated-byte check; this is a placeholder screen, not an
  entropy proof, and a permit signed under such a key no
  longer verifies). `inherit_many` separator-bearing role
  edges (`"2:ab" -> "c"` vs `"2:a" -> "bc"`) are pinned
  non-aliasing by test; no change was needed there.

- Differential hardening round 6 (additive, no breaking
  change): `SpentRequestStore`, the bounded spent-request
  record that makes a signed permit single-use.
  `claim_signed_permit` runs the full bound check first (a
  tampered, expired, wrong-expectation/tenant, or
  obligation-pending presentation burns nothing), then claims
  tenant + request id until `expires_at`; the identical
  permit, a re-signed copy under another key id, and a reissue
  reusing the request id with a longer window (whose refusal
  extends the record) are refused after the first claim, while
  the same request id in another tenant is a separate record.
  Capacity is explicit (`new(capacity)`, 1..=
  `max_spent_requests()` 65536, default 16384); a full store
  prunes expired records and otherwise refuses instead of
  evicting an unexpired claim. `prune(now)`, `len()`,
  `capacity()`, advisory `is_spent` (true for malformed input
  or a rolled-back clock), and raw `claim` for already-verified
  requests are included; malformed ids, non-positive or
  rolled-back `now`, and expiries beyond the maximum decision
  ttl fail closed, and claims/prunes carry a monotonic floor
  so pruning ahead of the clock cannot reopen spent requests.
  Honest limits: HMAC remains symmetric (every verifier can
  sign), one authoritative store instance must guard a permit
  with caller-serialised access (a clone forks the spent set,
  pinned by test; replicas need an external atomic record),
  and request ids must be unique per tenant for the permit
  window. `Policy.inherit_many(edges)` builds inheritance in
  O(existing + batch) with first-occurrence order (same edges
  and fingerprint as sequential `inherit`) and atomic refusal
  of invalid/over-cap batches; `Policy.inherit` itself stays
  O(edges) per call, because a cached index cannot be trusted
  while `role_edges` is a public mutable field.

- Differential hardening round 5 (additive): the decision
  expectation can name the tenant being served
  (`DecisionExpectation.new_with_tenant` / `.with_tenant_id`);
  a stated tenant must match the decision and the active
  policy exactly in `SignedDecision.is_permit_bound`, while an
  unstated tenant keeps the legacy active-policy binding.
  `Decision.is_permit_bound(policy, expectation)` runs the
  same expectation/tenant/floor/freshness checks unsigned
  (consistency, not forgery proof). `Decision.explain_redacted`
  renders a shareable account (verdict, timing, fingerprint,
  counts) with no subject, tenant, request id, resource,
  roles, obligation text, reason, or trace detail.
  `DecisionExpectation` gained a `tenant_id` field: constructor
  callers are unaffected, struct-literal builders must add it.

### Changed

- Differential hardening round 5 (breaking trace text): trace
  details no longer carry the request's actual effective
  roles, action, or resource id — selectors and condition
  attribute/operator only — so a personal resource path or
  group name cannot leak into logs via a denial trace;
  `explain()` still carries the actual values internally.
  The JSON parser deduplicates a role's duplicate parents
  before `inherit` (previously ~10^8 edge comparisons from
  under 1 MB of repeated parents; same edges and fingerprint),
  checks document size before scanning it, and duplicate-key
  checks use set membership. Set-attribute equality is linear
  via sets instead of quadratic Vec scans. A refused
  obligation discharge bounds its error labels. Condition
  numeric overflow/NaN-like JSON forms, duplicate keys at
  every level, depth-boundary nesting, obligation discharge
  after expiry, and expiry boundaries at the i64 edge were
  probed and already refused; regression tests pin them.
  HMAC remains symmetric and a signed permit is still not
  single-use by itself (caller spent-request record).

- Differential hardening round 4 (breaking): a present attribute
  of the wrong type on a selector-matching deny rule now applies
  the deny (fail closed, obligations and trace included) instead
  of silently disabling it — `resource.frozen` as the string
  `"true"` previously let a permit win over the frozen deny;
  absence still never holds and correctly typed values decide
  normally. `Policy.effective_roles` returns no roles for a
  cyclic, self-looping, over-depth (>32), or invalid-role graph
  (previously a partial closure a caller could authorise from
  while `evaluate` refused the same policy). `Policy.set_version`
  refuses any decrease. Signing refuses a trace that disagrees
  with the matched rules, a rule-matched decision naming no
  effective role, a repeated-byte key (not only all-zero), and a
  key id ending in punctuation. Resource ids refuse
  double percent-encoding (`%25...`). Transplant across tenant,
  policy version, and key rotation, condition-operator
  injection, and fingerprint field-separator variants were
  probed and already refused; regression tests pin them.

### Added

- Signed decisions (additive; unsigned semantics unchanged):
  `Decision.sign(key_id, key)` MACs a canonical, length-prefixed
  payload covering every decision field with HMAC-SHA256
  (`std.crypto.hmac_sha256`, caller-supplied key of
  32-512 bytes, all-zero refused, key id bound into payload and
  signature `v1:<key_id>:<hex>`); `Decision.signing_payload`
  exposes the exact bytes. `SignedDecision.verify` /
  `is_permit_at` / `is_permit_for` / `is_permit_bound` verify
  fail-closed with constant-time comparison; the bound gate
  additionally requires the expected request id, subject,
  action, and resource, the active policy, a fresh `now`, and a
  caller-held monotonic `not_before` floor, so obligation-
  discharge replay onto another request and clock rollback
  inside the validity window are refused. Only time-bound,
  internally consistent decisions sign (untimed, tenant-redacted,
  and permits-only-deny / rule-less-permit decisions are
  refused); discharging after signing invalidates the
  signature. HMAC is symmetric and a signed permit is not
  single-use by itself: the verifier must record the request id
  as spent until expiry.

### Changed

- Canonical-form aliasing and diamond DoS (breaking):
  `Policy.fingerprint` returns `""` for duplicate rule ids (two
  identical rules previously fingerprinted as one), an `exists`
  condition carrying a non-canonical value (previously aliased
  the real `exists`), a condition set element that is empty or
  over 256 bytes (previously hashed unbounded), and a canonical
  form over `max_canonical_policy_bytes()` (4 MB; a validated
  policy within every count cap could previously force a
  hundreds-of-megabytes canonical document on every evaluate).
  `policy_to_json` returns `""` for the same oversized/lossy
  shapes and for policies over the count caps, instead of
  emitting a document that silently rewrites an `exists`
  condition or grows without bound; duplicate rule ids are still
  emitted faithfully and refused by the parser. Semantic aliases
  (escape forms, `-0`, key order, empty `roles`, duplicate
  selectors/conditions/obligations/edges) still share a
  fingerprint by design. `Policy.effective_roles` returns no
  roles when any held or edge role name is empty or over 128
  bytes (previously it cloned and hashed oversized names), and
  role closure, cycle/depth validation, canonicalisation, and
  role-selector matching are now linear in edges/roles via
  adjacency maps and a seen set, so diamond inheritance graphs
  cost their edges, never their paths. Validate/parse error
  messages label oversized identifiers `<oversized>` instead of
  embedding them (message text only).

- Differential hardening (breaking): condition operator/value
  types must agree (integer comparisons, `in` set,
  `contains`/`substring`/`prefix` string, `exists` no value) —
  a type-mismatched deny condition previously never held and
  silently let a permit win; such policies are now invalid and
  such JSON does not load, and `policy_to_json` omits the
  `exists` value. `subject.roles` now carries effective
  (inherited) roles during evaluation. Decision fields are
  private with read-only `Decision.*` accessors (accessors
  return copies; discharging a copy does not discharge the
  original) — with the honest caveat, verified on toolchain
  0.0.28, that Blood does not enforce field privacy across
  packages, so this is discipline, not forgery proof. Role
  inheritance depth is capped at 32 edges, JSON nesting at 64
  levels / 1 MB with lone-surrogate escapes refused, the
  fingerprint is canonical SHA-256 (order/duplicate-insensitive,
  including a fix so a maximal 512-byte resource base with
  `/*` still fingerprints), trace details no longer carry
  attribute values, tenant-mismatch denials redact policy
  name/version/fingerprint, stray-wildcard selectors and
  invisible-Unicode identifiers are refused, selector prefix
  wildcards must match a non-empty segment, and
  `effective_roles` is bounded on unvalidated policies.

- Obligations discharge gate, decision binding, contains
  membership, audit escaping, and size caps (breaking): pending
  obligations now gate `Decision.is_permit()` — a Permit effect
  with undischarged obligations is not actionable until each is
  recorded by name via `Decision.discharge` (unknown or repeated
  discharge is an error; no discharge-all). Policies carry a
  version (`Policy.new_with_version`/`set_version`, JSON
  `"version"`, default 1) and decisions record `policy_version`
  and `policy_fingerprint`; `evaluate_at` with an `Evaluation`
  binding adds `request_id`/`evaluated_at`/`expires_at` (ttl
  capped at 3600s), actionable only via `is_permit_at` /
  `is_permit_for`, so expired decisions and decisions from a
  superseded policy version are rejected. `contains` is now set
  membership only (exact element of a string set; `notadmin` does
  not contain `admin`); substring matching moved to the explicit
  `substring` operator / `cond_substring`, and empty
  contains/substring/prefix/in condition values are invalid.
  `explain()` audit-escapes every interpolated value (controls,
  backslash, bidi/zero-width) so no field can forge an audit line.
  Policy/request size caps (1024 rules, 64 conditions per rule,
  4096 total, 128 selectors per kind, 32 obligations per rule,
  1024 role edges, plus subject-role/attribute/set caps) are
  enforced by validate, evaluate, builders, and the JSON parser;
  oversized policies are invalid and permit nothing. Role closure
  is breadth-first with a seen set and cycle detection is a single
  topological pass, and the per-rule trace can be opted out of
  with `Evaluation.without_trace` on hot paths.

- Tenant isolation and attribute provenance (breaking): policies,
  subjects, resources, and decisions carry a validated tenant id and
  cross-tenant evaluation denies before any rule runs; requests are
  built from `AuthenticatedSubject` (subject.*), `ServerContext`
  (env.*), and `ResourceSnapshot` (resource.*) with private fields
  and namespace-checked attributes, reserved engine-injected keys,
  and fail-closed re-validation in `evaluate` (empty subject/tenant,
  duplicate keys, misplaced namespaces, traversal resource ids, and
  invalid policies all deny). Policy JSON requires `tenant_id` and
  rejects duplicate keys at every level. `ne` on a type mismatch is
  now false, ordered comparisons cannot wrap at i64 extremes, and
  string-set equality is true set equality.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

### Honest limits

- The engine decides; the caller gathers. It authenticates
  nobody and fetches no attributes: authentication, attribute
  collection from trusted sources, policy storage/distribution,
  and obligation discharge are the application's. Blood 0.0.28
  does not enforce field privacy across packages, so private
  builder/decision fields are API discipline, not a barrier —
  never deserialise an unsigned decision from untrusted input
  and act on it. Expiry trusts the caller-supplied clock, and a
  signed permit is not single-use without the spent-request
  claim in one authoritative store. Nothing here is audited or
  certified.

Tested with Blood toolchain 0.0.28.

## [0.1.0] - 2026-12-31

### Added

- RBAC policy model with transitive role inheritance and cycle-safe
  effective-role closure.
- ABAC attribute conditions (`eq`, `ne`, `in`, `contains`, `gt`,
  `gte`, `lt`, `lte`, `prefix`, `exists`) over string, integer,
  boolean, and string-set values, fail-closed on absent attributes
  and type mismatches.
- Deny-overrides combining with default deny, obligations from the
  winning side, and a per-rule evaluation trace with a rendered
  explanation.
- Strict JSON policy parsing and serialization with round-trip
  preservation.
- Structural policy validation and property tests covering
  deny-wins, no-permit-without-a-rule, order independence, and
  deny monotonicity over generated policies.

Tested with Blood toolchain 0.0.28.
