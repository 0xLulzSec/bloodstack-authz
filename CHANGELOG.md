# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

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
