# TokenPolicy (Pure Rust) & TueToken-Core Design

**Date:** 2026-12-08
**Status:** Draft (pending approval)

## Intent & Why

Build `tokenpolicy` in pure Rust as both an embeddable library crate and a standalone CLI, with zero Python or PyO3 dependencies. To get fast, byte-exact BPE tokenization without linking `libpython`, we fork `tuetoken-org/tuetoken` (`v0.1.12`) into a pure-Rust workspace crate (`tuetoken-core`) while preserving its MIT license (`Copyright (c) 2026 Vadim Borisov`), and decouple `tokenpolicy` behind a `Tokenizer` trait so alternative backends (`tiktoken-rs`, HuggingFace `tokenizers`, or test mocks) can be plugged in cleanly.

## Goals

1. **Cargo Workspace (`crates/tuetoken-core` + `crates/tokenpolicy`)**:
   - `crates/tuetoken-core`: Pure-Rust BPE, pre-tokenization, normalization, and `tokenizer.json` loader extracted from `tuetoken-org/tuetoken` with all `pyo3` / `pyo3-build-config` / `cdylib` code removed.
   - `crates/tokenpolicy`: Library crate + `tokenpolicy` CLI binary.
2. **`Tokenizer` Trait**:
   - Minimal trait in `tokenpolicy` for encoding text to token IDs (`encode(&self, text: &str, add_special_tokens: bool)`), counting tokens, decoding token IDs, and inspecting vocab/special tokens (`special_tokens(&self) -> &[String]`, `is_special_token(&self, id: u32) -> bool`). *(Design call: explicit `add_special_tokens` and special-token query methods so special-token restrictions work uniformly across backends.)*
   - Default `tuetoken` feature enables `TueTokenAdapter` wrapping `tuetoken_core::TueTokenizer`.
3. **3-Stage `PolicyEngine`**:
   - **Stage 1 — Input & Unicode Guards:** Detect/handle invisible/zero-width characters, bidirectional overrides, control characters, and excessive combining marks. *(Design call: if a Stage 1 guard has action `Sanitize`, it strips/normalizes the offending characters in the working text **before** Stage 2 runs, preventing obfuscation from bypassing Stage 2 pattern matching.)*
   - **Stage 2 — Rule & Budget Evaluation:** Enforce `max_tokens`, `max_bytes` (`Warn`/`Block`), special-token restrictions (detecting literal special-token strings or special token IDs encoded with `add_special_tokens = false`; supports `Allow`/`Warn`/`Sanitize` strip/`Block`), and pattern rules (regex / literal matching, including opt-in built-in prompt-injection / obfuscation rules via `builtin_rules: true` in policy config, plus user-defined rules) with actions `Allow`, `Warn`, `Sanitize` (optional `replacement`, defaulting to `"[REDACTED]"`), `Block`.
   - **Stage 3 — Post-Sanitization Re-Evaluation:** Whenever `Sanitize` modifies the text, re-run tokenization and Stage 2 budget/rule checks on the sanitized text once (bounded; if any `Block` or unresolved violation remains, final verdict is `Block`).
4. **Policy Configs & CLI**:
   - Load policy configs from JSON, YAML, or TOML (minimal/empty configs only run explicitly declared rules; `builtin_rules: true` opts into built-in prompt-injection/obfuscation rules).
   - CLI subcommands:
     - `tokenpolicy check`: Evaluate input text (inline, file, or stdin) against a policy and tokenizer; emit human-readable or `--json` verdict; exit `0` (`Allow`, `Warn`, or `Sanitize` after Stage 3 passes), `1` (`Block`), `2` (config/usage error).
     - `tokenpolicy inspect`: Tokenize input and print token count, byte count, token IDs/strings, and Unicode/guard diagnostics.

## Non-Goals

- Python / PyO3 bindings or wheel builds.
- HTTP server / reverse-proxy daemon in v1 (embeddable library + CLI only).
- Training new BPE vocabularies.
- Network calls during tests (all tests must run offline using synthetic `tokenizer.json` fixtures).

## Anti-Goals

- Pulling `pyo3` or `libpython` anywhere into `Cargo.lock`.
- Stripping or altering `tuetoken`'s MIT copyright notice (`Copyright (c) 2026 Vadim Borisov`).
- Allowing `Sanitize` to pass through without re-tokenizing and re-checking token budgets.

## Constraints

- **Pure Rust:** `cargo tree` must contain no `pyo3` or Python crates.
- **License Preservation:** `crates/tuetoken-core/LICENSE` preserves the exact MIT License from `tuetoken-org/tuetoken` (`Copyright (c) 2026 Vadim Borisov`), and `crates/tuetoken-core/Cargo.toml` documents the upstream fork origin.
- **Rust Toolchain:** Tested on `rustc 1.99.1` / `cargo 1.99.1`, edition 2021.

## Approaches Considered

1. **Cargo Workspace (`crates/tuetoken-core` + `crates/tokenpolicy`) — Picked**
   - Keeps `tuetoken`'s MIT attribution and upstream diffing isolated in `crates/tuetoken-core`, while `crates/tokenpolicy` stays clean and backend-agnostic via the `Tokenizer` trait and optional `tuetoken` feature flag.
2. **Single Crate (`src/tuetoken/` module)**
   - Simpler `Cargo.toml`, but mixes third-party forked code with `tokenpolicy` code and makes feature-gating or separate publishing awkward.
3. **Separate External Fork Repo**
   - Cleanest repo boundary, but slows down iteration across two repositories.

## Architecture & Module Sketch

### `crates/tuetoken-core`
- Keeps all 12 pure-Rust internal modules from `tuetoken` (`blockscan`, `bpe`, `chunk_table`, `cjk`, `fast_load`, `norm`, `perf`, `pretok`, `pretok_pipe`, `unicode`, `unicode_tables`, `utf8_simd`).
- Replaces the PyO3 `src/lib.rs` with a pure-Rust `TueTokenizer` struct:
  - `TueTokenizer::from_file(path: impl AsRef<Path>) -> Result<Self, TueTokenError>`
  - `TueTokenizer::from_json_bytes(bytes: &[u8]) -> Result<Self, TueTokenError>`
  - `encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TueTokenError>`
  - `encode_ordinary(&self, text: &str) -> Result<Vec<u32>, TueTokenError>`
  - `decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TueTokenError>`
  - `count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TueTokenError>`
  - `vocab_size(&self) -> usize`
  - `token_to_id(&self, token: &str) -> Option<u32>`
  - `id_to_token(&self, id: u32) -> Option<&str>`

### `crates/tokenpolicy`
- `tokenizer.rs`: `Tokenizer` trait (`name`, `vocab_size`, `encode`, `decode`, `count_tokens`, `id_to_token`, `token_to_id`, `special_tokens`, `is_special_token`) + `TueTokenAdapter` (`#[cfg(feature = "tuetoken")]`).
- `policy.rs`: `PolicyConfig`, `Rule`, `Action` (`Allow`, `Warn`, `Sanitize`, `Block`), `GuardConfig`, config loader (JSON/YAML/TOML).
- `guards.rs`: Unicode/obfuscation scanners & sanitizers (zero-width, bidi overrides, control chars, combining-mark floods).
- `engine.rs`: `PolicyEngine` executing the 3-stage pipeline and returning `EvaluationResult` (verdict, `sanitized_text`, `token_count`, `findings`).
- `main.rs` (or `bin/tokenpolicy.rs`): `clap`-based CLI with `check` and `inspect`.

## Left to the Builder

- Exact internal helper types, error enum variants, and CLI flag ergonomics.
- Choosing lightweight YAML/TOML/JSON parsing crates (`serde`, `serde_json`, `serde_yaml`/`serde_yml`, `toml`, `regex`, `clap`, `thiserror`).
- Designing the minimal offline synthetic `tokenizer.json` fixture(s) for tests.
