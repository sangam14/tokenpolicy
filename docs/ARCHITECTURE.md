# TokenPolicy Architecture

**TokenPolicy** is a pure-Rust, tokenizer-aware security and policy engine for LLM inputs, templates, and tool capabilities. It embeds a pure-Rust MIT-licensed fork of `tuetoken` (`tuetoken-core`) behind a backend-agnostic `Tokenizer` trait (`tp-tokenizer`), with `pyo3`, `pyo3-ffi`, and `pyo3-build-config` explicitly banned in [deny.toml](file:///Users/apple/tokenpolicy/deny.toml).

## 1. Crate Dependency Architecture (16-Crate Acyclic DAG)

Every arrow below reflects an actual dependency in `crates/*/Cargo.toml`. Dashed arrows (`-.->`) denote optional feature-gated edges (`tuetoken`, enabled by default).

```mermaid
flowchart TB
    subgraph Surface["Surface & Enforcement"]
        CLI["tp-cli (tokenpolicy binary)"]
        GW["tp-gateway (end-to-end request/tool pipeline)"]
    end

    subgraph PolicyExec["Policy Core, Compiler & VM"]
        COMP["tp-compiler (PolicyConfig -> PolicyProgram)"]
        POL["tp-policy (config loader & 3-stage PolicyEngine)"]
        VM["tp-vm (bounded-step bytecode VM)"]
        IR["tp-ir (PolicyProgram & Instruction IR)"]
    end

    subgraph TrustDetect["Trust, Templates, Detection & Telemetry"]
        TMPL["tp-template (ChatML & delimiter guard)"]
        CAP["tp-capability (tool trust & arg guards)"]
        PROV["tp-provenance (span & token trust tags)"]
        DET["tp-detector (injection/exfil risk report)"]
        INF["tp-inference (entropy & linear scorer)"]
        TEL["tp-telemetry (atomic counters & audit events)"]
    end

    subgraph Core["Core Primitives & Tokenization"]
        UNI["tp-unicode (Stage 1 Unicode/obfuscation guards)"]
        AUTO["tp-automata (AhoCorasick & RegexSet)"]
        TOK["tp-tokenizer (Tokenizer trait & adapter)"]
        TUE["tuetoken-core (pure-Rust BPE, MIT)"]
    end

    CLI --> POL
    CLI --> COMP
    CLI --> TOK
    CLI --> UNI
    CLI --> TUE

    GW --> POL
    GW --> TOK
    GW --> DET
    GW --> TMPL
    GW --> CAP
    GW --> PROV
    GW --> TEL

    COMP --> IR
    COMP --> POL
    COMP --> UNI
    COMP --> AUTO

    VM --> IR
    VM --> AUTO
    VM --> TOK
    VM --> UNI

    IR --> UNI

    POL --> TOK
    POL --> UNI
    POL --> AUTO
    POL -.->|tuetoken feature| TUE

    TMPL --> PROV
    TMPL --> AUTO
    CAP --> PROV
    PROV --> TOK

    DET --> AUTO
    DET --> INF
    DET --> UNI

    TOK -.->|tuetoken feature| TUE
```

## 2. End-to-End Request & Tool-Call Flow (`tp-gateway`)

```mermaid
flowchart LR
    REQ["User / System Prompt"] --> POL["tp-policy (Stages 1-3)"]
    REQ --> DET["tp-detector (Signatures + Score)"]
    POL -->|Blocked or Score >= Threshold| DENY["Reject + Record AuditEvent"]
    POL -->|Allow / Warn / Sanitize| TMPL["tp-template (Delimiter Guard + ProvenanceMap)"]
    DET --> TMPL
    TMPL -->|Delimiter Injection| DENY
    TMPL -->|Safe Prompt| OUT["RenderedPrompt + TelemetrySink"]

    CALL["ToolCall (tool, args, TrustLevel)"] --> CAP["tp-capability (Trust & Arg Regex Check)"]
    CAP -->|Allow / Deny| TOOL["Authorize or Block Tool Execution"]
```

## 3. 3-Stage Policy Evaluation Pipeline (`tp-policy` & `tp-vm`)

```mermaid
flowchart TD
    IN["Input Text"] --> S1["Stage 1: tp-unicode guards (zero-width, bidi, control, combining)"]
    S1 -->|Guard Action = Block| BLK["Verdict::Block (sanitized_text = None)"]
    S1 -->|Warn / Sanitize / Allow| S2["Stage 2: Budgets, Special Tokens, LiteralAutomaton, RegexAutomaton"]
    S2 -->|Any Block rule/budget| BLK
    S2 -->|Modified by Sanitize?| CHK{Text modified in Stage 2?}
    CHK -->|No| DONE["Verdict::Allow / Warn / Sanitize"]
    CHK -->|Yes| S3["Stage 3: Bounded Re-Evaluation (re-tokenize & re-check budgets/rules)"]
    S3 -->|Over budget or remaining violation| BLK
    S3 -->|Clean| SAN["Verdict::Sanitize (sanitized_text = Some)"]
```

## Layer & Crate Responsibilities

### 1. Core Primitives & Tokenization
- **`tuetoken-core`** (`crates/tuetoken-core`): Pure-Rust BPE engine forked from `tuetoken-org/tuetoken` (`MIT`, `Copyright (c) 2026 Vadim Borisov`). Exposes `TueTokenizer` (`from_file`, `from_json_bytes`, `encode`, `encode_ordinary`, `encode_with_offsets`, `decode`, `count_tokens`, `iter_vocab`, `token_bytes`, `special_tokens`, `is_special_token`) with zero `pyo3` dependencies.
- **`tp-tokenizer`** (`crates/tp-tokenizer`): Backend-agnostic `Tokenizer` trait (`encode`, `encode_with_offsets`, `decode`, `count_tokens`, `vocab`, `special_tokens`, `is_special_token`) + optional `TueTokenAdapter` (`tuetoken` feature).
- **`tp-unicode`** (`crates/tp-unicode`): Stage 1 Unicode/obfuscation scanner & sanitizer (`zero_width`, `bidi_override`, `control_chars`, `excessive_combining`) and shared `Action` / `GuardConfig` types.
- **`tp-automata`** (`crates/tp-automata`): Single-pass `LiteralAutomaton` (`aho-corasick` leftmost-longest) and `RegexAutomaton` (`RegexSet` matcher + `NoExpand` literal replacement).

### 2. Policy Core, Compiler & VM
- **`tp-policy`** (`crates/tp-policy`): JSON/YAML/TOML `PolicyConfig` loader, opt-in `builtin_rules()`, and 3-stage `PolicyEngine`.
- **`tp-ir`** (`crates/tp-ir`): Typed `PolicyProgram`, `Instruction` set, and `validate()` checking jump bounds, step budgets (`max_steps > 0`), and budget actions.
- **`tp-compiler`** (`crates/tp-compiler`): Compiles `PolicyConfig` + tokenizer special tokens into validated `tp-ir::PolicyProgram`.
- **`tp-vm`** (`crates/tp-vm`): Deterministic bounded-step bytecode VM (`CompiledProgram`, `Vm::execute`) enforcing `max_steps` with parity against `PolicyEngine`.

### 3. Trust, Templates, Detection & Telemetry
- **`tp-provenance`** (`crates/tp-provenance`): `TrustLevel` (`System > Developer > User > Retrieved > ToolOutput`), `SpanTag`, `ProvenanceMap`, and `token_trusts` mapping byte offsets to token-level trust.
- **`tp-template`** (`crates/tp-template`): ChatML `TemplateBuilder` tagging each span in `ProvenanceMap` and blocking delimiter injection in untrusted spans.
- **`tp-capability`** (`crates/tp-capability`): `CapabilityGuard` enforcing per-tool allowlists, minimum `TrustLevel`, and denied argument regexes.
- **`tp-inference`** (`crates/tp-inference`): `TextFeatures` (byte entropy, non-ASCII ratio, invisible-char count, uppercase ratio) and `LinearScorer`.
- **`tp-detector`** (`crates/tp-detector`): Combines `tp-automata` injection/exfiltration signatures with `tp-unicode` guards and `tp-inference` risk scores.
- **`tp-telemetry`** (`crates/tp-telemetry`): Thread-safe `TelemetrySink` with atomic verdict/token counters and `AuditEvent` history.

### 4. Surface & Enforcement
- **`tp-gateway`** (`crates/tp-gateway`): `Gateway` orchestrating `PolicyEngine`, `Detector`, `TemplateBuilder`, `CapabilityGuard`, and `TelemetrySink`.
- **`tp-cli`** (`crates/tp-cli`): `tokenpolicy` CLI (`check`, `inspect`, `compile`) with human-readable and `--json` output and exit codes `0` (allow/warn/sanitize), `1` (block), `2` (error).

## Repository Assets & Assurance
- **`policies/`**: Curated YAML policy packs (`structural/`, `injection/`, `unicode/`, `exfiltration/`, `capability/`).
- **`models/manifests/`**: Model manifest inventory (`mini_bpe_manifest.json`).
- **`datasets/`**: Offline evaluation corpora (`benign/`, `adversarial/`, `multilingual/`).
- **`verification/`**: Kani proof harness (`verification/kani/proofs.rs`) and Verus Stage 3 invariant spec (`verification/verus/stage3_invariants.rs`).
- **`fuzz/` & `benches/` & `examples/`**: Fuzz targets (`fuzz_tokenizer_load`, `fuzz_guards`), benchmark entry point, and CLI example.

## Core Security Invariants
1. **No PyO3 / `libpython`:** Enforced via [deny.toml](file:///Users/apple/tokenpolicy/deny.toml) and `cargo tree`.
2. **Sanitization Re-Verification:** Any Stage 2 `Sanitize` mutation MUST be re-tokenized and re-checked in Stage 3 before returning `Verdict::Sanitize`; `sanitized_text` is always `None` when `Verdict::Block`.
3. **Fail-Closed Parsing:** Malformed `tokenizer.json` (sparse IDs, missing ByteLevel byte tokens, invalid UTF-8) and invalid policy/budget configs return `Err(...)`, never panicking or failing open.
4. **Canonical BPE Parity:** Non-monotonic BPE merge tables and >64-byte chunks fall back cleanly to `bpe::merge_canonical`.
