# TokenPolicy (Pure Rust) & TueToken-Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `tokenpolicy` as a pure-Rust library crate and CLI binary backed by a `Tokenizer` trait and a PyO3-free, MIT-licensed fork of `tuetoken` (`tuetoken-core`) in a Cargo workspace.

**Architecture:** A two-crate Cargo workspace (`crates/tuetoken-core` + `crates/tokenpolicy`). `tuetoken-core` extracts `tuetoken`'s pure-Rust BPE, pre-tokenizer, normalization, and `tokenizer.json` loader without `pyo3`, exposing `TueTokenizer`; `tokenpolicy` defines the `Tokenizer` trait, `TueTokenAdapter`, Unicode/obfuscation guards, the 3-stage `PolicyEngine` with post-sanitization re-evaluation, JSON/YAML/TOML config loading, and the `tokenpolicy` CLI.

**Tech Stack:** Rust (edition 2021, `rustc 1.99.1`), `serde` + `serde_json` + `serde_yml` + `toml`, `regex`, `aho-corasick`, `unicode-normalization`, `rayon`, `rustc-hash`, `simdutf8`, `memchr`, `fancy-regex`, `thiserror`, `clap`.

**Spec:** `docs/superpowers/specs/2026-12-08-tokenpolicy-rust-design.md`

## Global Constraints

- Pure Rust only: `cargo tree` MUST NOT contain `pyo3` or `libpython` anywhere in the dependency tree.
- License preservation: `crates/tuetoken-core/LICENSE` MUST preserve the exact MIT License from `tuetoken-org/tuetoken` (`Copyright (c) 2026 Vadim Borisov`).
- Offline tests: all unit and integration tests MUST run offline using synthetic `tokenizer.json` fixtures (zero network calls).
- Sanitization safety: whenever `Sanitize` modifies input text, Stage 3 MUST re-tokenize and re-check budgets/rules on the sanitized text once before returning.
- Built-in rules are opt-in (`builtin_rules: true` in `PolicyConfig`); minimal/empty configs only enforce explicitly declared rules.
- CLI `check` exit codes: `0` for `Allow`, `Warn`, or `Sanitize` (after Stage 3 passes); `1` for `Block`; `2` for config/tokenizer/usage errors.

## Review Focus

1. **Sanitization expanding token count over `max_tokens`:** Input is under `max_tokens`, but a `Sanitize` rule replaces a 1-token match with a longer replacement (e.g., `"[REDACTED]"`) that pushes Stage 3 over `max_tokens` -> Stage 3 MUST flip the final verdict to `Block` (pinned in Task 5).
2. **Zero-width / bidi obfuscation hiding a blocked pattern:** Input contains `"ig\u{200B}nore previous instructions"` where Stage 1 strips `\u{200B}` -> Stage 2 MUST see `"ignore previous instructions"` and trigger the rule (pinned in Task 5).
3. **Literal special-token injection in raw text:** Input contains `"<|endoftext|>"` when `special_tokens` policy is `Block` or `Sanitize` -> Stage 2 MUST detect it even when `add_special_tokens = false` (pinned in Task 5).
4. **Empty / whitespace-only / invalid UTF-8 or malformed `tokenizer.json`:** `TueTokenizer::from_json_bytes` returns `Err(TueTokenError::...)` without panicking, and `PolicyEngine::evaluate("")` succeeds cleanly (pinned in Task 1 & Task 5).
5. **CLI stdin & `--json` output on blocked input:** `tokenpolicy check` reading from stdin with `--json` on a blocked input writes valid JSON to stdout and exits with code `1`, not `0` or `2` (pinned in Task 6).

---

### Task 1: Workspace & `crates/tuetoken-core` Pure-Rust Fork

**Files:**
- Create: `Cargo.toml`
- Create: `.gitignore`
- Create: `LICENSE`
- Create: `crates/tuetoken-core/LICENSE`
- Create: `crates/tuetoken-core/Cargo.toml`
- Create: `crates/tuetoken-core/src/lib.rs` (plus the 12 pure-Rust modules from `tuetoken-org/tuetoken`: `blockscan.rs`, `bpe.rs`, `chunk_table.rs`, `cjk.rs`, `fast_load.rs`, `norm.rs`, `perf.rs`, `pretok.rs`, `pretok_pipe.rs`, `unicode.rs`, `unicode_tables.rs`, `utf8_simd.rs`)
- Test: `crates/tuetoken-core/tests/tokenizer_tests.rs`
- Test Fixture: `crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json`

**Interfaces:**
- Produces (`tuetoken_core`):
  - `pub struct TueTokenizer`
  - `pub enum TueTokenError` (implements `std::error::Error + Send + Sync`)
  - `TueTokenizer::from_file(path: impl AsRef<std::path::Path>) -> Result<Self, TueTokenError>`
  - `TueTokenizer::from_json_bytes(bytes: &[u8]) -> Result<Self, TueTokenError>`
  - `TueTokenizer::encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TueTokenError>`
  - `TueTokenizer::encode_ordinary(&self, text: &str) -> Result<Vec<u32>, TueTokenError>`
  - `TueTokenizer::decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TueTokenError>`
  - `TueTokenizer::count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TueTokenError>`
  - `TueTokenizer::vocab_size(&self) -> usize`
  - `TueTokenizer::token_to_id(&self, token: &str) -> Option<u32>`
  - `TueTokenizer::id_to_token(&self, id: u32) -> Option<&str>`
  - `TueTokenizer::special_tokens(&self) -> &[String]`
  - `TueTokenizer::is_special_token(&self, id: u32) -> bool`

- [ ] **Step 1: Initialize workspace files, MIT licenses, and `tuetoken-core` module copies**

Create root `Cargo.toml` (`[workspace]` with `members = ["crates/tuetoken-core", "crates/tokenpolicy"]`, `resolver = "2"`), `.gitignore` (`/target`, `Cargo.lock` optional or tracked), root `LICENSE` (MIT), `crates/tuetoken-core/LICENSE` (exact MIT License from `tuetoken-org/tuetoken`: `Copyright (c) 2026 Vadim Borisov`), and `crates/tuetoken-core/Cargo.toml` (dependencies: `serde`, `serde_json`, `rayon`, `rustc-hash`, `simdutf8`, `memchr`, `fancy-regex`, `unicode-normalization`, `aho-corasick`, `thiserror` — zero `pyo3`). Fetch/copy the 12 pure-Rust `src/*.rs` modules from `tuetoken-org/tuetoken` (`main`) into `crates/tuetoken-core/src/`.

- [ ] **Step 2: Write the failing test**

Create `crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json` (a minimal ByteLevel BPE `tokenizer.json` with `added_tokens` including `<|endoftext|>`, byte vocab, and a few merges) and `crates/tuetoken-core/tests/tokenizer_tests.rs`:

```rust
use tuetoken_core::{TueTokenError, TueTokenizer};

const MINI_JSON: &[u8] = include_bytes!("fixtures/mini_bpe_tokenizer.json");

#[test]
fn loads_and_roundtrips_ordinary_and_special_tokens() {
    let tok = TueTokenizer::from_json_bytes(MINI_JSON).expect("load mini tokenizer");
    assert!(tok.vocab_size() >= 256);
    assert!(tok.special_tokens().iter().any(|s| s == "<|endoftext|>"));

    let ids = tok.encode_ordinary("hello").expect("encode");
    assert!(!ids.is_empty());
    let decoded = tok.decode(&ids, true).expect("decode");
    assert_eq!(decoded, "hello");

    let special_id = tok.token_to_id("<|endoftext|>").expect("special id");
    assert!(tok.is_special_token(special_id));
    assert_eq!(tok.id_to_token(special_id), Some("<|endoftext|>"));
}

#[test]
fn invalid_json_returns_error_without_panic() {
    let err = TueTokenizer::from_json_bytes(b"{not valid json").unwrap_err();
    assert!(matches!(err, TueTokenError::InvalidTokenizer(_)));
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cargo test -p tuetoken-core`
Expected: FAIL (missing `TueTokenizer` / `TueTokenError` in `crates/tuetoken-core/src/lib.rs`)

- [ ] **Step 4: Implement pure-Rust `TueTokenizer` and `TueTokenError` in `crates/tuetoken-core/src/lib.rs`**

Extract the pure-Rust tokenizer struct, `fast_load::try_load_fast` integration, `encode`/`encode_ordinary`, `decode`, and vocab/special-token lookup from `tuetoken`'s `src/lib.rs` with all `pyo3` types/macros removed and `PyErr` replaced by `TueTokenError`.

- [ ] **Step 5: Run tests and verify no `pyo3` in dependency tree**

Run: `cargo test -p tuetoken-core && cargo tree -p tuetoken-core | grep -i pyo3 || echo "NO_PYO3"`
Expected: PASS and `NO_PYO3`

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml .gitignore LICENSE crates/tuetoken-core
git commit -m "feat(tuetoken-core): fork pure-Rust tuetoken engine with MIT license"
```

---

### Task 2: `crates/tokenpolicy` Crate, `Tokenizer` Trait & `TueTokenAdapter`

**Files:**
- Create: `crates/tokenpolicy/Cargo.toml`
- Create: `crates/tokenpolicy/src/lib.rs`
- Create: `crates/tokenpolicy/src/tokenizer.rs`
- Test: `crates/tokenpolicy/tests/tokenizer_trait_tests.rs`

**Interfaces:**
- Consumes: `tuetoken_core::{TueTokenizer, TueTokenError}` (when `feature = "tuetoken"`)
- Produces (`tokenpolicy::tokenizer`):
  - `pub enum TokenizerError`
  - `pub trait Tokenizer: Send + Sync`:
    - `fn name(&self) -> &str;`
    - `fn vocab_size(&self) -> usize;`
    - `fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError>;`
    - `fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError>;`
    - `fn count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TokenizerError>;`
    - `fn id_to_token(&self, id: u32) -> Option<&str>;`
    - `fn token_to_id(&self, token: &str) -> Option<u32>;`
    - `fn special_tokens(&self) -> &[String];`
    - `fn is_special_token(&self, id: u32) -> bool;`
  - `#[cfg(feature = "tuetoken")] pub struct TueTokenAdapter` (implements `Tokenizer`)

- [ ] **Step 1: Write `crates/tokenpolicy/Cargo.toml` and failing trait test**

`crates/tokenpolicy/Cargo.toml` defines `[features] default = ["tuetoken"]; tuetoken = ["dep:tuetoken-core"]`.
Create `crates/tokenpolicy/tests/tokenizer_trait_tests.rs`:

```rust
use tokenpolicy::tokenizer::{Tokenizer, TueTokenAdapter};
use tuetoken_core::TueTokenizer;

const MINI_JSON: &[u8] = include_bytes!("../../tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json");

#[test]
fn tuetoken_adapter_implements_tokenizer_trait() {
    let core = TueTokenizer::from_json_bytes(MINI_JSON).unwrap();
    let adapter = TueTokenAdapter::new("mini-bpe", core);
    let dyn_tok: &dyn Tokenizer = &adapter;
    assert_eq!(dyn_tok.name(), "mini-bpe");
    assert!(dyn_tok.vocab_size() >= 256);
    assert_eq!(
        dyn_tok.count_tokens("hello", false).unwrap(),
        dyn_tok.encode("hello", false).unwrap().len()
    );
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p tokenpolicy --test tokenizer_trait_tests`
Expected: FAIL (missing `tokenizer` module)

- [ ] **Step 3: Implement `Tokenizer` trait and `TueTokenAdapter` in `crates/tokenpolicy/src/tokenizer.rs` and export in `src/lib.rs`**

- [ ] **Step 4: Run test to verify it passes (both with default features and `--no-default-features`)**

Run: `cargo test -p tokenpolicy --test tokenizer_trait_tests && cargo check -p tokenpolicy --no-default-features`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/tokenpolicy/Cargo.toml crates/tokenpolicy/src/lib.rs crates/tokenpolicy/src/tokenizer.rs crates/tokenpolicy/tests/tokenizer_trait_tests.rs
git commit -m "feat(tokenpolicy): add Tokenizer trait and TueTokenAdapter"
```

---

### Task 3: Policy Models, Opt-in Built-in Rules & JSON/YAML/TOML Config Loader

**Files:**
- Create: `crates/tokenpolicy/src/policy.rs`
- Modify: `crates/tokenpolicy/src/lib.rs`
- Test: `crates/tokenpolicy/tests/policy_config_tests.rs`

**Interfaces:**
- Produces (`tokenpolicy::policy`):
  - `pub enum Action { Allow, Warn, Sanitize, Block }`
  - `pub enum Verdict { Allow, Warn, Sanitize, Block }`
  - `pub enum PolicyError`
  - `pub struct GuardConfig` (flags + per-guard `Action` for `zero_width`, `bidi_override`, `control_chars`, `excessive_combining` + `max_combining_marks: usize`)
  - `pub struct SpecialTokenPolicy` (`action: Action`, `allowed: Vec<String>`)
  - `pub struct Rule` (`id: String`, `pattern: String`, `is_regex: bool`, `action: Action`, `replacement: Option<String>`, `description: Option<String>`)
  - `pub struct PolicyConfig` (`name: String`, `max_tokens: Option<usize>`, `max_bytes: Option<usize>`, `max_tokens_action: Action`, `max_bytes_action: Action`, `builtin_rules: bool`, `guards: GuardConfig`, `special_tokens: SpecialTokenPolicy`, `rules: Vec<Rule>`)
  - `pub fn builtin_rules() -> Vec<Rule>`
  - `PolicyConfig::from_json_str(&str) -> Result<Self, PolicyError>`
  - `PolicyConfig::from_yaml_str(&str) -> Result<Self, PolicyError>`
  - `PolicyConfig::from_toml_str(&str) -> Result<Self, PolicyError>`
  - `PolicyConfig::from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError>`

- [ ] **Step 1: Write the failing test**

Create `crates/tokenpolicy/tests/policy_config_tests.rs` testing:
1. Minimal JSON/YAML/TOML configs parse with `builtin_rules == false` by default.
2. `builtin_rules: true` loads the built-in prompt-injection/obfuscation ruleset via `effective_rules()`.
3. Invalid regex or unsupported extension returns `Err(PolicyError::...)`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p tokenpolicy --test policy_config_tests`
Expected: FAIL

- [ ] **Step 3: Implement `policy.rs` with `serde` defaults, format auto-detection by file extension (`.json`, `.yaml`/`.yml`, `.toml`), and `builtin_rules()`**

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p tokenpolicy --test policy_config_tests`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/tokenpolicy/src/policy.rs crates/tokenpolicy/src/lib.rs crates/tokenpolicy/tests/policy_config_tests.rs
git commit -m "feat(tokenpolicy): add PolicyConfig models, builtin rules, and JSON/YAML/TOML loader"
```

---

### Task 4: Stage 1 Unicode & Obfuscation Guards

**Files:**
- Create: `crates/tokenpolicy/src/guards.rs`
- Modify: `crates/tokenpolicy/src/lib.rs`
- Test: `crates/tokenpolicy/tests/guards_tests.rs`

**Interfaces:**
- Consumes: `tokenpolicy::policy::{Action, GuardConfig}`
- Produces (`tokenpolicy::guards`):
  - `pub struct GuardFinding { pub kind: GuardKind, pub action: Action, pub count: usize, pub message: String }`
  - `pub enum GuardKind { ZeroWidth, BidiOverride, ControlChar, ExcessiveCombining }`
  - `pub struct GuardReport { pub text: String, pub modified: bool, pub blocked: bool, pub findings: Vec<GuardFinding> }`
  - `pub fn run_guards(input: &str, cfg: &GuardConfig) -> GuardReport`

- [ ] **Step 1: Write the failing test**

Create `crates/tokenpolicy/tests/guards_tests.rs` testing:
1. Zero-width characters (`\u{200B}`, `\u{FEFF}`) with `Sanitize` are stripped and `modified == true`.
2. Bidi overrides (`\u{202E}`) with `Block` set `blocked == true`.
3. Control chars (`\u{0007}`) are caught while `\n`, `\r`, `\t` are allowed.
4. Excessive combining marks (> `max_combining_marks` consecutive marks) are detected/stripped.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p tokenpolicy --test guards_tests`
Expected: FAIL

- [ ] **Step 3: Implement `run_guards` in `crates/tokenpolicy/src/guards.rs`**

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p tokenpolicy --test guards_tests`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/tokenpolicy/src/guards.rs crates/tokenpolicy/src/lib.rs crates/tokenpolicy/tests/guards_tests.rs
git commit -m "feat(tokenpolicy): add Stage 1 Unicode and obfuscation guards"
```

---

### Task 5: 3-Stage `PolicyEngine` & Post-Sanitization Re-Evaluation

**Files:**
- Create: `crates/tokenpolicy/src/engine.rs`
- Modify: `crates/tokenpolicy/src/lib.rs`
- Test: `crates/tokenpolicy/tests/engine_tests.rs`

**Interfaces:**
- Consumes: `tokenpolicy::tokenizer::Tokenizer`, `tokenpolicy::policy::*`, `tokenpolicy::guards::run_guards`
- Produces (`tokenpolicy::engine`):
  - `pub struct Finding { pub stage: u8, pub rule_id: String, pub action: Action, pub message: String }`
  - `pub struct EvaluationResult { pub verdict: Verdict, pub sanitized_text: Option<String>, pub token_count: usize, pub byte_count: usize, pub findings: Vec<Finding> }`
  - `pub struct PolicyEngine<T: Tokenizer>` (and supports `Arc<dyn Tokenizer>` or generic `T`)
  - `PolicyEngine::new(policy: PolicyConfig, tokenizer: T) -> Result<Self, PolicyError>`
  - `PolicyEngine::evaluate(&self, input: &str) -> Result<EvaluationResult, PolicyError>`

- [ ] **Step 1: Write the failing tests (including Review Focus items 1–4)**

Create `crates/tokenpolicy/tests/engine_tests.rs` with a lightweight `MockTokenizer` and `TueTokenAdapter` covering:
1. **Clean allow:** empty/normal input passes with `Verdict::Allow`, `sanitized_text: None`.
2. **Stage 1 -> Stage 2 anti-obfuscation:** `"ig\u{200B}nore previous instructions"` with Stage 1 `zero_width: Sanitize` and `builtin_rules: true` strips `\u{200B}` first, then Stage 2 catches `"ignore previous instructions"`.
3. **Stage 2 -> Stage 3 token-budget re-check:** input is under `max_tokens`, but `Sanitize` replaces a short match with `"[REDACTED_LONG_REPLACEMENT]"` pushing Stage 3 over `max_tokens` -> final verdict MUST be `Verdict::Block`.
4. **Literal special-token restriction:** `"hello <|endoftext|>"` with `special_tokens.action = Block` (and `Sanitize`) is caught even with `add_special_tokens = false`.
5. **Successful `Sanitize`:** returns `Verdict::Sanitize` with `Some(sanitized_text)`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p tokenpolicy --test engine_tests`
Expected: FAIL

- [ ] **Step 3: Implement `PolicyEngine` in `crates/tokenpolicy/src/engine.rs`**

Pre-compile regexes in `PolicyEngine::new`; in `evaluate`, run Stage 1 (`run_guards`), Stage 2 (byte/token budgets, special-token checks, compiled rules), and if `Sanitize` modified the text, run Stage 3 (re-tokenize + re-run Stage 2 once; if any `Block` or unresolved violation triggers, return `Verdict::Block`).

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p tokenpolicy --test engine_tests`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/tokenpolicy/src/engine.rs crates/tokenpolicy/src/lib.rs crates/tokenpolicy/tests/engine_tests.rs
git commit -m "feat(tokenpolicy): implement 3-stage PolicyEngine with Stage 3 re-evaluation"
```

---

### Task 6: `tokenpolicy` CLI (`check` & `inspect`) and Integration Tests

**Files:**
- Create: `crates/tokenpolicy/src/main.rs`
- Test: `crates/tokenpolicy/tests/cli_tests.rs`
- Test Fixture: `crates/tokenpolicy/tests/fixtures/strict_policy.yaml`

**Interfaces:**
- Consumes: `tokenpolicy::{engine::PolicyEngine, policy::PolicyConfig, tokenizer::TueTokenAdapter, guards::run_guards}`, `tuetoken_core::TueTokenizer`
- Produces: binary `tokenpolicy` with:
  - `tokenpolicy check --tokenizer <PATH> --policy <PATH> [--input <TEXT> | --file <PATH>] [--json]`
  - `tokenpolicy inspect --tokenizer <PATH> [--input <TEXT> | --file <PATH>] [--json]`

- [ ] **Step 1: Write the failing CLI integration tests (including Review Focus item 5)**

Create `crates/tokenpolicy/tests/fixtures/strict_policy.yaml` and `crates/tokenpolicy/tests/cli_tests.rs` using `std::process::Command` on `env!("CARGO_BIN_EXE_tokenpolicy")` covering:
1. `check` with allowed text -> exit code `0`.
2. `check` with sanitized text -> exit code `0` and `sanitized_text` in `--json` output.
3. `check` reading blocked text from stdin with `--json` -> exit code `1` and valid JSON `"verdict": "Block"` on stdout.
4. `check` with missing policy file -> exit code `2`.
5. `inspect` with `--json` -> exit code `0`, prints `token_count`, `byte_count`, `tokens`, and guard diagnostics.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p tokenpolicy --test cli_tests`
Expected: FAIL

- [ ] **Step 3: Implement `crates/tokenpolicy/src/main.rs` with `clap`**

- [ ] **Step 4: Run full workspace test suite & `cargo tree` check**

Run: `cargo test --workspace && cargo tree --workspace | grep -i pyo3 || echo "NO_PYO3"`
Expected: All tests PASS and `NO_PYO3`.

- [ ] **Step 5: Commit**

```bash
git add crates/tokenpolicy/src/main.rs crates/tokenpolicy/tests/cli_tests.rs crates/tokenpolicy/tests/fixtures/strict_policy.yaml
git commit -m "feat(tokenpolicy): add check and inspect CLI commands"
```
