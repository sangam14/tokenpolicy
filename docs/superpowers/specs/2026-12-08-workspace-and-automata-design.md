# TokenPolicy 16-Crate Workspace & `tp-automata` Design

**Date:** 2026-12-08
**Status:** Draft (pending approval)

## Intent & Why

Restructure `tokenpolicy` into a 16-crate modular Rust workspace (`crates/tuetoken-core` + `crates/tp-*`) with top-level `policies/`, `models/manifests/`, `verification/`, `datasets/`, `fuzz/`, `benches/`, `tests/`, and `examples/`. Migrate the existing tested `tokenpolicy` library and CLI into `tp-tokenizer`, `tp-unicode`, `tp-automata`, `tp-policy`, and `tp-cli`, replacing per-rule linear scanning in `PolicyEngine` with single-pass multi-pattern automata (`tp-automata`), while scaffolding the remaining 10 `tp-*` crates as clean compiling workspace members.

## Goals

1. **Top-Level Workspace Layout:**
   - `Cargo.toml` (workspace with all 16 crates in `crates/`), `rust-toolchain.toml`, `deny.toml`, `README.md`.
   - Top-level directories: `policies/{structural,injection,unicode,exfiltration,capability}/`, `models/manifests/`, `verification/{kani,verus}/`, `datasets/{benign,adversarial,multilingual}/`, `fuzz/`, `benches/`, `tests/`, `examples/`.
2. **Core Active Crates (Migrated + `tp-automata`):**
   - `tuetoken-core`: Pure-Rust BPE engine (MIT `Copyright (c) 2026 Vadim Borisov`), offsets, and vocabulary APIs.
   - `tp-tokenizer`: `Tokenizer` trait, `TokenizerError`, and `TueTokenAdapter` (behind default `tuetoken` feature).
   - `tp-unicode`: Stage 1 Unicode & obfuscation guards (`GuardConfig`, `GuardKind`, `GuardFinding`, `GuardReport`, `run_guards`).
   - `tp-automata`: Multi-pattern text & special-token automata:
     - `LiteralAutomaton`: `aho-corasick` leftmost-longest matcher for literal rules and restricted special tokens.
     - `RegexAutomaton`: `regex::RegexSet` prefilter + compiled `regex::Regex` set for regex rules (scanning candidates only when `RegexSet` matches).
     - `PatternSet` / `MatchHit`: unified compiled pattern-automaton API used by `tp-policy`.
   - `tp-policy`: `Action`, `Verdict`, `PolicyError`, `PolicyConfig`, `Rule`, `SpecialTokenPolicy`, `builtin_rules()`, JSON/YAML/TOML loader, and 3-stage `PolicyEngine` powered by `tp-unicode`, `tp-automata`, and `tp-tokenizer`.
   - `tp-cli`: `tokenpolicy` binary (`check` & `inspect` commands, exit codes `0`/`1`/`2`).
3. **Scaffolded Workspace Crates (10 Crates):**
   - `tp-ir`, `tp-compiler`, `tp-vm`, `tp-provenance`, `tp-template`, `tp-detector`, `tp-inference`, `tp-gateway`, `tp-capability`, `tp-telemetry` — each with a valid `Cargo.toml`, `src/lib.rs` module doc, and smoke test so `cargo test --workspace` compiles and passes cleanly.
4. **Clean Migration:**
   - Remove the old `crates/tokenpolicy/` crate once its code and tests are migrated to `crates/tp-*` and `tests/`.

## Non-Goals

- Implementing full business logic for the 10 scaffolded crates (`tp-ir`, `tp-compiler`, `tp-vm`, `tp-provenance`, `tp-template`, `tp-detector`, `tp-inference`, `tp-gateway`, `tp-capability`, `tp-telemetry`) in this pass.
- Re-introducing `pyo3` or Python dependencies anywhere in `Cargo.lock`.

## Constraints

- `cargo test --workspace` passes with zero failures.
- `cargo check -p tp-tokenizer --no-default-features` and `cargo check -p tp-policy --no-default-features` pass.
- `cargo tree --workspace` contains zero `pyo3` dependencies.
- `crates/tuetoken-core/LICENSE` preserves `Copyright (c) 2026 Vadim Borisov` (MIT).

## Approaches Considered

1. **Full Workspace Scaffold + Migrate Core + Implement `tp-automata` — Picked**
   - Lays down the exact 16-crate structure, migrates all working code and tests cleanly, and implements `tp-automata` with `AhoCorasick` + `RegexSet`.
2. **Active 6 Crates Only**
   - Avoids stub crates now, but defers establishing the target repo layout.
