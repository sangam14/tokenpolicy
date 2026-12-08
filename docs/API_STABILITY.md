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

## Policy decisions and tool arguments

- All overlapping literal matches participate in policy decisions. Literal
  sanitization applies the leftmost-longest sanitizing matches before Stage 3.
- A hard byte or token rejection returns the budget finding and omits token IR.
  The byte limit is checked on the text after Unicode guards. On a byte
  rejection, tokenization is skipped and the token count is zero. Warnings
  continue through evaluation.
- Tool authorization requires a JSON object. Legacy string-based calls check
  both the supplied and normalized JSON. Rust applications can parse once with
  `ToolCall::parse_arguments`, validate the object against the tool's schema,
  and use `authorize_arguments` or `authorize_tool_arguments` before passing
  that same object to execution.

## Crate documentation

Each publishable crate has a `README.md` beside its `Cargo.toml` describing its
scope, key API, and relevant integration notes. Workspace-level architecture,
threat assumptions, third-party tokenizer integrations, and this policy live
under `docs/`.
