# TokenPolicy Architecture

**TokenPolicy** is a pure-Rust, tokenizer-aware security and policy engine for LLM inputs, templates, and tool capabilities. **Its central innovation is Security-aware Token IR (`SecurityTokenStream`)**: instead of bare integer token IDs (`Vec<u32>`), TokenPolicy emits every token paired with its UTF-8 byte span, `TrustLevel` provenance, security bitflags (`SPECIAL`, `UNICODE_OBFUSCATED`, `PATTERN_MATCHED`, `SANITIZED`, `CROSSES_TRUST_BOUNDARY`), and matched rule/guard attributions. It embeds a pure-Rust MIT-licensed fork of `tuetoken` (`tuetoken-core`) behind a backend-agnostic `Tokenizer` trait (`tp-tokenizer`), with `pyo3`, `pyo3-ffi`, and `pyo3-build-config` explicitly banned in [deny.toml](file:///Users/apple/tokenpolicy/deny.toml).

Operational assumptions and detector limitations are documented in the [threat model](THREAT_MODEL.md); tokenizer integration examples and compatibility expectations are in [TOKENIZER_INTEGRATIONS.md](TOKENIZER_INTEGRATIONS.md) and [API_STABILITY.md](API_STABILITY.md).

## 1. Crate Dependency Architecture (16-Crate Acyclic DAG)

Every arrow below reflects an actual dependency in `crates/*/Cargo.toml`. Dashed arrows (`-.->`) denote optional feature-gated edges (`tuetoken`, enabled by default).

```mermaid
flowchart TB
    subgraph Surface["Surface & Enforcement"]
        CLI["tp-cli (check, inspect, compile; --ir)"]
        GW["tp-gateway (prompt, rendered IR, tool pipeline)"]
    end

    subgraph PolicyExec["Policy Core, Compiler & VM"]
        COMP["tp-compiler (PolicyConfig -> PolicyProgram)"]
        POL["tp-policy (3-stage PolicyEngine -> SecurityTokenStream)"]
        VM["tp-vm (bounded-step VM -> SecurityTokenStream)"]
        IR["tp-ir (SecurityTokenStream & PolicyProgram IR)"]
    end

    subgraph TrustDetect["Trust, Templates, Detection & Telemetry"]
        TMPL["tp-template (ChatML & delimiter guard)"]
        CAP["tp-capability (tool trust & arg guards)"]
        PROV["tp-provenance (ProvenanceMap & Token IR builder)"]
        DET["tp-detector (injection/exfil risk report)"]
        INF["tp-inference (entropy & linear scorer)"]
        TEL["tp-telemetry (consistent counters & audit events)"]
    end

    subgraph Core["Core Primitives & Tokenization"]
        UNI["tp-unicode (Stage 1 guards + byte spans)"]
        AUTO["tp-automata (AhoCorasick & RegexSet + byte spans)"]
        TOK["tp-tokenizer (Tokenizer trait & offsets)"]
        TUE["tuetoken-core (pure-Rust BPE, MIT)"]
    end

    CLI --> IR & PROV & POL & COMP & TOK & UNI & TUE
    GW --> IR & POL & TOK & DET & TMPL & CAP & PROV & TEL
    COMP --> IR & POL & UNI & AUTO
    VM --> IR & PROV & AUTO & TOK & UNI
    POL --> IR & PROV & TOK & UNI & AUTO
    POL -.->|tuetoken feature| TUE
    IR --> UNI
    TMPL --> PROV & AUTO
    CAP --> PROV
    PROV --> IR & TOK
    DET --> AUTO & INF & UNI
    TOK -.->|tuetoken feature| TUE
```

## 2. Security-Aware Token IR Flow (`tp-gateway` & `tp-policy`)

```mermaid
flowchart LR
    REQ["User Prompt"] --> S1["Stage 1: tp-unicode (working text + guard spans)"]
    S1 --> S2["Stage 2/3: tp-automata + budgets (working text + edit-remapped spans)"]
    S2 --> IR1["policy_result.token_ir (SecurityTokenStream)"]
    REQ --> DET["tp-detector (Risk Score)"]
    IR1 -->|Allowed| TMPL["tp-template (ChatML + ProvenanceMap)"]
    DET --> TMPL
    TMPL -->|Safe| IR2["rendered_token_ir (add_special_tokens=true + CROSSES_TRUST_BOUNDARY check)"]
    IR1 -->|Blocked| DENY["Reject + AuditEvent"]
    TMPL -->|DelimiterInjection| DENY
    IR2 -->|Cross-Boundary Blocked| DENY
    IR2 -->|Clean| OUT["RenderedPrompt + SecurityTokenStream"]
```

## Layer & Crate Responsibilities

### 1. Core Primitives & Tokenization
- **`tuetoken-core`** (`crates/tuetoken-core`): Pure-Rust BPE engine forked from `tuetoken-org/tuetoken` (`MIT`, `Copyright (c) 2026 Vadim Borisov`). Exposes `TueTokenizer` (`from_file`, `from_json_bytes`, `encode`, `encode_ordinary`, `encode_with_offsets`, `decode`, `count_tokens`, `iter_vocab`, `token_bytes`, `special_tokens`, `is_special_token`) with zero `pyo3` dependencies.
- **`tp-tokenizer`** (`crates/tp-tokenizer`): Backend-agnostic `Tokenizer` trait (`encode`, `encode_with_offsets`, `decode`, `count_tokens`, `vocab`, `special_tokens`, `is_special_token`) + optional `TueTokenAdapter` (`tuetoken` feature).
- **`tp-unicode`** (`crates/tp-unicode`): Stage 1 Unicode/obfuscation scanner & sanitizer reporting working-text byte spans/edit points (`GuardFinding.spans`).
- **`tp-automata`** (`crates/tp-automata`): Single-pass `LiteralAutomaton` (`aho-corasick`) and `RegexAutomaton` (`RegexSet`) with `matched_spans` and `replace_*_with_edits` span tracking.

### 2. Security-Aware Token IR, Compiler & VM
- **`tp-ir`** (`crates/tp-ir`): Houses both **Security-aware Token IR** (`TrustLevel`, `ByteSpan`, `TokenFlags`, `SpanAnnotation`, `SecurityToken`, `SecurityTokenStream`, `remap_annotations_after_edits`) and **Policy Program IR** (`PolicyProgram`, `Instruction`, `validate()`).
- **`tp-provenance`** (`crates/tp-provenance`): `ProvenanceMap`, `crosses_trust_boundary`, and shared `build_security_token_stream` combining tokenizer offsets, provenance trust, and span annotations.
- **`tp-policy`** (`crates/tp-policy`): JSON/YAML/TOML `PolicyConfig` loader, opt-in `builtin_rules()`, and 3-stage `PolicyEngine` (`evaluate` / `evaluate_with_provenance`) emitting `EvaluationResult.token_ir` and enforcing `block_cross_boundary_tokens`.
- **`tp-compiler`** (`crates/tp-compiler`): Compiles `PolicyConfig` + tokenizer special tokens into validated `tp-ir::PolicyProgram`.
- **`tp-vm`** (`crates/tp-vm`): Deterministic bounded-step bytecode VM (`CompiledProgram`, `Vm::execute_with_provenance`) producing `VmResult.token_ir` with parity against `PolicyEngine`.

### 3. Trust, Templates, Detection, Telemetry & Surface
- **`tp-template`** (`crates/tp-template`): ChatML `TemplateBuilder` tagging each span in `ProvenanceMap` and blocking delimiter injection in untrusted spans.
- **`tp-capability`** (`crates/tp-capability`): `CapabilityGuard` enforcing per-tool allowlists, minimum `TrustLevel`, and denied argument regexes.
- **`tp-inference`** (`crates/tp-inference`): `TextFeatures` and `LinearScorer`.
- **`tp-detector`** (`crates/tp-detector`): Multi-signal injection/exfiltration/obfuscation detector.
- **`tp-telemetry`** (`crates/tp-telemetry`): Atomic verdict/token counters and a bounded in-memory recent `AuditEvent` history.
- **`tp-gateway`** (`crates/tp-gateway`): `Gateway` producing both `policy_result.token_ir` and `rendered_token_ir` while enforcing `CROSSES_TRUST_BOUNDARY` and capability checks.
- **`tp-cli`** (`crates/tp-cli`): `tokenpolicy` CLI (`check`, `inspect`, `compile`, with `--ir` support for emitting `SecurityTokenStream`).

## Core Security Invariants
1. **No PyO3 / `libpython`:** Enforced via [deny.toml](file:///Users/apple/tokenpolicy/deny.toml) and `cargo tree`.
2. **Sanitization Re-Verification:** Any Stage 2 `Sanitize` mutation MUST be re-tokenized and re-checked in Stage 3; `sanitized_text` is always `None` when `Verdict::Block`.
3. **Token IR Attribution Parity:** Zero-length sanitized edits attach deterministically (`tok.start <= pos < tok.end`, or trailing token at EOF), and multi-rule replacement spans are remapped accurately across sequential Stage 2 edits.
4. **Trust-Boundary Protection:** Tokens spanning multiple `TrustLevel` segments are flagged `CROSSES_TRUST_BOUNDARY` and blocked when `block_cross_boundary_tokens` is enabled.
