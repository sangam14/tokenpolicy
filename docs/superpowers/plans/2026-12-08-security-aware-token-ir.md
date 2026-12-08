# Security-Aware Token IR Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Security-aware Token IR (`SecurityTokenStream`) the central data spine of TokenPolicy across `tp-ir`, `tp-unicode`, `tp-automata`, `tp-provenance`, `tp-policy`, `tp-compiler`, `tp-vm`, `tp-gateway`, and `tp-cli`.

**Architecture:** `tp-ir` defines `TrustLevel`, `ByteSpan`, `TokenFlags`, `SecurityToken`, `SpanAnnotation`, and `SecurityTokenStream::build(...)`. `tp-unicode` and `tp-automata` emit exact byte spans alongside detections/replacements; `tp-provenance` re-exports `TrustLevel` and detects multi-trust boundary overlaps; `tp-policy` and `tp-vm` both emit `token_ir: SecurityTokenStream` via the shared `tp-ir` builder; `tp-gateway` emits `rendered_token_ir` and blocks cross-boundary merges; `tp-cli` exposes `--ir` on `check` and `inspect`.

**Tech Stack:** Rust (edition 2021), `serde`, `serde_json`, `aho-corasick`, `regex`, `clap`.

**Spec:** `docs/superpowers/specs/2026-12-08-security-aware-token-ir-design.md`

## Global Constraints

- Pure Rust, zero `pyo3` (`deny.toml` / `cargo tree` verified).
- Acyclic 16-crate DAG preserved (no new crates).
- Existing `evaluate(&input)` / `execute(..., input)` APIs remain backwards-compatible wrappers.
- Zero-length sanitized deletion points `(pos, pos)` attach deterministically to the token containing `pos` (`tok.start <= pos && pos < tok.end`) or, at EOF (`pos == text_len`), the trailing token (`tok.end == text_len`).

## Review Focus

1. **Zero-width stripping at start (`"\u{200B}hello"`), middle (`"ig\u{200B}nore"`), and end (`"hi\u{200B}"`):** `UNICODE_OBFUSCATED` + `SANITIZED` and `rule_hits` MUST attach to the expected token without out-of-bounds panics or silent drops.
2. **Stage 2 replacement span drift:** When multiple literal/regex matches are replaced with different-length strings (e.g., `"x"` -> `"[REDACTED]"`), `PATTERN_MATCHED` and `SANITIZED` spans MUST align with post-sanitization `working` offsets, not stale pre-replacement offsets.
3. **BPE token crossing a `System`/`User` boundary:** A single token spanning `[system_end - k .. system_end + m]` MUST get `TokenFlags::CROSSES_TRUST_BOUNDARY` and trigger `Verdict::Block` when `block_cross_boundary_tokens: true`.
4. **Custom `Tokenizer` without `encode_with_offsets` support:** `PolicyEngine` / `Vm` MUST gracefully fall back to whole-input spans `(0, working.len())` instead of failing evaluation.
5. **`PolicyEngine` vs `Vm` parity on `token_ir`:** Both engines MUST emit identical `SecurityToken` IDs, spans, trust levels, flags, and rule hits.

---

### Task 1: Canonical Token IR in `tp-ir` & `tp-provenance` Boundary Checks

**Files:**
- Modify: `crates/tp-ir/src/lib.rs`
- Modify: `crates/tp-provenance/Cargo.toml`
- Modify: `crates/tp-provenance/src/lib.rs`
- Test: `crates/tp-ir/tests/ir_tests.rs`
- Test: `crates/tp-provenance/tests/provenance_tests.rs`

**Interfaces:**
- Produces (`tp_ir`):
  - `pub enum TrustLevel { System = 0, Developer = 1, User = 2, Retrieved = 3, ToolOutput = 4 }`
  - `pub struct ByteSpan { pub start: usize, pub end: usize }` (`overlaps`, `matches_edit_point`)
  - `pub struct TokenFlags` (`NONE`, `SPECIAL`, `UNICODE_OBFUSCATED`, `PATTERN_MATCHED`, `SANITIZED`, `CROSSES_TRUST_BOUNDARY`; `contains`, `insert`, `is_empty`, `bits`)
  - `pub struct SpanAnnotation { pub span: ByteSpan, pub flags: TokenFlags, pub rule_id: Option<String> }`
  - `pub struct TokenProvenanceInput { pub span: ByteSpan, pub trust: TrustLevel, pub crosses_boundary: bool }`
  - `pub struct SecurityToken { pub id: u32, pub surface: String, pub span: ByteSpan, pub trust: TrustLevel, pub flags: TokenFlags, pub rule_hits: Vec<String> }`
  - `pub struct SecurityTokenStream { pub tokens: Vec<SecurityToken>, pub text_len: usize, pub max_trust_risk: TrustLevel }` (`build`, `cross_boundary_tokens`, `flagged_tokens`, `to_ids`)
- Consumes (`tp_provenance`): `tp_ir::TrustLevel` (re-exported); adds `ProvenanceMap::crosses_trust_boundary(&self, start: usize, end: usize) -> bool`.

- [ ] **Step 1: Write failing tests in `crates/tp-ir/tests/ir_tests.rs` and `crates/tp-provenance/tests/provenance_tests.rs`**
- [ ] **Step 2: Run `cargo test -p tp-ir -p tp-provenance` to verify failure**
- [ ] **Step 3: Implement Token IR types & `SecurityTokenStream::build` in `crates/tp-ir/src/lib.rs`, wire `tp-provenance` to re-export `TrustLevel` and add `crosses_trust_boundary`**
- [ ] **Step 4: Run `cargo test -p tp-ir -p tp-provenance` and verify pass**

---

### Task 2: Byte-Span Attribution in `tp-unicode` & `tp-automata`

**Files:**
- Modify: `crates/tp-unicode/src/lib.rs`
- Modify: `crates/tp-automata/src/lib.rs`
- Test: `crates/tp-unicode/tests/guards_tests.rs`
- Test: `crates/tp-automata/tests/automata_tests.rs`

**Interfaces:**
- Produces (`tp_unicode`): `GuardFinding.spans: Vec<(usize, usize)>` (exact working-text spans/edit points).
- Produces (`tp_automata`):
  - `LiteralAutomaton::matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)>`
  - `LiteralAutomaton::replace_all_with_spans<'a, F>(&self, text: &str, replacer: F) -> (String, Vec<(usize, usize, usize)>)`
  - `RegexAutomaton::matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)>`
  - `RegexAutomaton::replace_index_with_spans(&self, text: &str, idx: usize, replacement: &str) -> (String, Vec<(usize, usize)>)`

- [ ] **Step 1: Write failing span tests in `guards_tests.rs` and `automata_tests.rs`**
- [ ] **Step 2: Run `cargo test -p tp-unicode -p tp-automata` to verify failure**
- [ ] **Step 3: Implement span tracking in `tp-unicode/src/lib.rs` and `tp-automata/src/lib.rs`**
- [ ] **Step 4: Run `cargo test -p tp-unicode -p tp-automata` and verify pass**

---

### Task 3: Security-Aware Token IR in `tp-policy`, `tp-compiler`, and `tp-vm`

**Files:**
- Modify: `crates/tp-ir/src/lib.rs` (`PolicyProgram.block_cross_boundary_tokens: bool`)
- Modify: `crates/tp-policy/Cargo.toml`, `crates/tp-policy/src/policy.rs`, `crates/tp-policy/src/engine.rs`
- Modify: `crates/tp-compiler/src/lib.rs`
- Modify: `crates/tp-vm/Cargo.toml`, `crates/tp-vm/src/lib.rs`
- Test: `crates/tp-policy/tests/engine_tests.rs`, `crates/tp-compiler/tests/parity_tests.rs`

**Interfaces:**
- Consumes: `tp_ir::{SecurityTokenStream, SpanAnnotation, TokenFlags, ByteSpan, TrustLevel}`, `tp_provenance::ProvenanceMap`, `tp_unicode::GuardFinding.spans`, `tp_automata` span methods.
- Produces:
  - `PolicyConfig.block_cross_boundary_tokens: bool`
  - `EvaluationResult.token_ir: SecurityTokenStream`, `PolicyEngine::evaluate_with_provenance(&self, input: &str, provenance: Option<&ProvenanceMap>)`
  - `VmResult.token_ir: SecurityTokenStream`, `Vm::execute_with_provenance(&compiled, &tokenizer, input, provenance)`

- [ ] **Step 1: Write failing Token IR + cross-boundary + parity tests in `engine_tests.rs` and `parity_tests.rs`**
- [ ] **Step 2: Run `cargo test -p tp-policy -p tp-compiler -p tp-vm` to verify failure**
- [ ] **Step 3: Implement Token IR building, post-sanitization span alignment, and cross-boundary enforcement in `tp-policy`, `tp-compiler`, and `tp-vm`**
- [ ] **Step 4: Run `cargo test -p tp-policy -p tp-compiler -p tp-vm` and verify pass**

---

### Task 4: `tp-gateway` Rendered Token IR, `tp-cli --ir`, and `docs/ARCHITECTURE.md`

**Files:**
- Modify: `crates/tp-gateway/Cargo.toml`, `crates/tp-gateway/src/lib.rs`, `crates/tp-gateway/tests/gateway_tests.rs`
- Modify: `crates/tp-cli/Cargo.toml`, `crates/tp-cli/src/main.rs`, `crates/tp-cli/tests/cli_tests.rs`
- Modify: `docs/ARCHITECTURE.md`

- [ ] **Step 1: Write failing tests for `GatewayResponse.rendered_token_ir`, cross-boundary block in gateway, and `tokenpolicy check --ir --json` / `inspect --ir --json`**
- [ ] **Step 2: Run `cargo test -p tp-gateway -p tp-cli` to verify failure**
- [ ] **Step 3: Implement `rendered_token_ir` in `tp-gateway`, `--ir` flag in `tp-cli`, and update `docs/ARCHITECTURE.md`**
- [ ] **Step 4: Run full workspace suite (`cargo test --workspace`, `--no-default-features` checks, `NO_PYO3`), verify clean, and commit**
