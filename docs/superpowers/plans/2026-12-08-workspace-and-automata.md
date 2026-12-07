# 16-Crate Workspace & `tp-automata` Implementation Plan

**Goal:** Migrate `tokenpolicy` into the 16-crate workspace layout (`tuetoken-core` + 15 `tp-*` crates), implement `tp-automata` (`AhoCorasick` + `RegexSet`), and keep all existing and new tests green with zero `pyo3` dependencies.

**Spec:** `docs/superpowers/specs/2026-12-08-workspace-and-automata-design.md`

## Tasks

1. **Top-level workspace files & directories + 10 scaffolded `tp-*` crates**
   - Create `rust-toolchain.toml`, `deny.toml`, `README.md`, and top-level directories (`policies/{structural,injection,unicode,exfiltration,capability}/`, `models/manifests/`, `verification/{kani,verus}/`, `datasets/{benign,adversarial,multilingual}/`, `fuzz/`, `benches/`, `tests/`, `examples/`).
   - Scaffold `tp-ir`, `tp-compiler`, `tp-vm`, `tp-provenance`, `tp-template`, `tp-detector`, `tp-inference`, `tp-gateway`, `tp-capability`, `tp-telemetry` with `Cargo.toml`, `src/lib.rs`, and a smoke test.
2. **Migrate `tp-tokenizer` and `tp-unicode`**
   - Create `crates/tp-tokenizer` (migrated `Tokenizer` trait + `TueTokenAdapter` behind `tuetoken` feature) and its tests.
   - Create `crates/tp-unicode` (migrated `GuardConfig`, `GuardKind`, `GuardFinding`, `GuardReport`, `run_guards`) and its tests.
3. **Implement `tp-automata` (TDD)**
   - Write failing tests for `LiteralAutomaton` (`aho-corasick` leftmost-longest matching + replacement), `RegexAutomaton` (`regex::RegexSet` prefilter + `Regex` matching), and `PatternAutomaton`.
   - Implement `crates/tp-automata/src/lib.rs`.
4. **Migrate `tp-policy` wired to `tp-tokenizer`, `tp-unicode`, and `tp-automata`**
   - Create `crates/tp-policy` (`policy.rs` + `engine.rs` using `tp_unicode::run_guards` and `tp_automata::{LiteralAutomaton, RegexAutomaton}`) and migrate `policy_config_tests` and `engine_tests`.
5. **Migrate `tp-cli` (`tokenpolicy` binary) & remove legacy `crates/tokenpolicy`**
   - Create `crates/tp-cli` with `src/main.rs`, `tests/cli_tests.rs`, `tests/fixtures/strict_policy.yaml`.
   - Update root `Cargo.toml` to list all 16 crates and remove `crates/tokenpolicy`.
   - Run `cargo test --workspace`, `cargo check -p tp-tokenizer --no-default-features`, `cargo check -p tp-policy --no-default-features`, and `cargo tree --workspace | grep -i pyo3 || echo "NO_PYO3"`.
