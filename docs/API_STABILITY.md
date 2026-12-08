# API and Versioning Policy

## Current status

The TokenPolicy workspace crates are at `0.y.z`; their public APIs are
pre-1.0 and may change between minor releases. The `tuetoken-core` fork has its
own version and license and should be treated as an independently versioned
crate.

## Compatibility expectations

- After a crate reaches `1.0.0`, its public API follows Semantic Versioning:
  compatible additions are minor releases, and breaking changes are major
  releases.
- Before `1.0.0`, breaking changes are permitted in minor releases. They
  should still be documented in release notes and migration guidance.
- Serialized policy, manifest, and IR formats are compatibility surfaces.
  Changes to them should be versioned or made with explicit compatibility
  handling; Rust type compatibility alone is not sufficient.
- Security fixes may require behavior changes. Document their impact and
  provide a migration note where configuration or decisions change.
- Deprecate public items before removal when practical, and include the
  replacement in the deprecation message and release notes.

## Crate documentation

Each publishable crate has a `README.md` beside its `Cargo.toml` describing its
scope, key API, and relevant integration notes. Workspace-level architecture,
threat assumptions, third-party tokenizer integrations, and this policy live
under `docs/`.
