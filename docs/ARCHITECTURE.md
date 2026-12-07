# TokenPolicy Architecture

**TokenPolicy** is a pure-Rust, tokenizer-aware security and policy engine for LLM inputs, outputs, templates, and tool capabilities. It eliminates Python/PyO3 dependencies by embedding a pure-Rust MIT-licensed fork of `tuetoken` (`tuetoken-core`) behind a backend-agnostic `Tokenizer` trait (`tp-tokenizer`).

## Crate Dependency Architecture

```mermaid
flowchart TD
    CLI["tp-cli (tokenpolicy binary)"]
    GW["tp-gateway (HTTP/proxy enforcement)"]
    TEL["tp-telemetry (metrics & audit logs)"]

    POL["tp-policy (3-stage PolicyEngine & config)"]
    VM["tp-vm (bytecode policy VM)"]
    COMP["tp-compiler (policy -> IR -> bytecode)"]
    IR["tp-ir (typed policy IR)"]

    DET["tp-detector (injection/exfil scoring)"]
    INF["tp-inference (local classifier/heuristics)"]
    TMPL["tp-template (chat-template & boundary guards)"]
    PROV["tp-provenance (taint & origin tracking)"]
    CAP["tp-capability (tool/action permissions)"]

    UNI["tp-unicode (Stage 1 Unicode & obfuscation guards)"]
    AUTO["tp-automata (AhoCorasick & RegexSet automata)"]
    TOK["tp-tokenizer (Tokenizer trait & adapters)"]
    TUE["tuetoken-core (pure-Rust BPE, MIT)"]

    CLI --> POL
    CLI --> TOK
    CLI --> UNI
    CLI --> TUE

    GW --> POL
    GW --> CAP
    GW --> TEL

    POL --> UNI
    POL --> AUTO
    POL --> TOK
    POL --> VM

    VM --> IR
    COMP --> IR
    COMP --> AUTO

    DET --> INF
    DET --> AUTO
    TMPL --> TOK
    TMPL --> PROV
    CAP --> PROV

    TOK --> TUE
```

## Layer & Crate Responsibilities

### 1. Tokenization Layer (Implemented)
- **`tuetoken-core`**: Pure-Rust BPE engine forked from `tuetoken-org/tuetoken` (`MIT`, `Copyright (c) 2026 Vadim Borisov`), providing `TueTokenizer`, `encode_with_offsets`, `iter_vocab`, and `token_bytes` with zero `pyo3` dependencies.
- **`tp-tokenizer`**: Backend-agnostic `Tokenizer` trait (`encode`, `encode_with_offsets`, `decode`, `count_tokens`, `vocab`, `special_tokens`, `is_special_token`) + `TueTokenAdapter` (`tuetoken` feature).

### 2. Normalization & Matching Layer (Implemented)
- **`tp-unicode`**: Stage 1 Unicode and obfuscation guards (`zero_width`, `bidi_override`, `control_chars`, `excessive_combining`) with `Allow` / `Warn` / `Sanitize` / `Block`.
- **`tp-automata`**: Single-pass `LiteralAutomaton` (`aho-corasick` leftmost-longest) and `RegexAutomaton` (`RegexSet` prefilter + `NoExpand` replacement).

### 3. Policy Core & Execution Layer (`tp-policy` Implemented; Compiler/VM Planned)
- **`tp-policy`**: JSON/YAML/TOML policy loader, opt-in `builtin_rules()`, and 3-stage `PolicyEngine`:
  1. Stage 1: Unicode/obfuscation sanitization or blocking (`tp-unicode`).
  2. Stage 2: Byte/token budgets, special-token restrictions, and `tp-automata` pattern rules.
  3. Stage 3: Bounded post-sanitization re-evaluation (guarantees sanitization never bypasses token budgets or introduces new violations).
- **`tp-ir`**: Typed intermediate representation for policies (budgets, automata IDs, provenance predicates, capability checks).
- **`tp-compiler`**: Compiles `PolicyConfig` + `policies/*.yaml` packs into validated `tp-ir` and `tp-vm` bytecode, folding literal/regex sets into `tp-automata`.
- **`tp-vm`**: Deterministic, bounded-step bytecode VM for executing compiled policies without runtime regex compilation or unbounded loops.

### 4. Trust, Template & Detection Layer (Planned)
- **`tp-provenance`**: Tracks character/token-span provenance (`System`, `Developer`, `User`, `Retrieved`, `ToolOutput`) across prompt assembly.
- **`tp-template`**: Chat-template rendering and structural boundary enforcement (ensuring untrusted spans cannot forge role delimiters like `<|im_start|>`).
- **`tp-inference`**: Lightweight pure-Rust scoring/inference primitives (feature extractors, linear/tree/ONNX-free scorers) for heuristic classification.
- **`tp-detector`**: Prompt-injection, data-exfiltration, and multilingual adversarial detectors combining `tp-automata` signatures with `tp-inference` scoring.
- **`tp-capability`**: Capability-based tool-call & action authorization (evaluating whether a prompt/provenance context may invoke specific tools or arguments).

### 5. Surface & Operations Layer (`tp-cli` Implemented; Gateway/Telemetry Planned)
- **`tp-cli`**: `tokenpolicy` CLI (`check`, `inspect`) with human-readable and `--json` output and exit codes `0` (allow/warn/sanitize), `1` (block), `2` (error).
- **`tp-gateway`**: Embeddable/standalone LLM gateway middleware enforcing `tp-policy`, `tp-template`, and `tp-capability` on requests and responses.
- **`tp-telemetry`**: Structured audit events, verdict counters, and latency/token-budget metrics.

## Repository Assets & Assurance
- **`policies/`**: Versioned policy packs (`structural/`, `injection/`, `unicode/`, `exfiltration/`, `capability/`).
- **`models/manifests/`**: Tokenizer & detector model manifests (SHA-256 checksums, vocab sizes, special-token inventories).
- **`datasets/`**: Offline evaluation corpora (`benign/`, `adversarial/`, `multilingual/`).
- **`verification/`**: Formal proofs and bounded model checks (`kani/` harnesses for BPE/budget/Stage-3 invariants, `verus/` specs).
- **`fuzz/` & `benches/`**: `cargo-fuzz` targets for `tuetoken-core` JSON/UTF-8 parsing and `tp-policy` Stage 1–3; Criterion benchmarks for throughput.

## Core Security Invariants
1. **No PyO3 / `libpython`:** Enforced via `deny.toml` and `cargo tree`.
2. **Sanitization Re-Verification:** Any `Sanitize` mutation MUST be re-tokenized and re-checked in Stage 3 before returning `Verdict::Sanitize`.
3. **Fail-Closed Parsing:** Malformed `tokenizer.json` (sparse IDs, missing ByteLevel byte tokens, invalid UTF-8) and invalid policy configs return `Err(...)`, never panicking or failing open.
4. **Canonical BPE Parity:** Non-monotonic BPE merge tables and >64-byte chunks fall back cleanly to `bpe::merge_canonical`.
