# TokenPolicy Phased Roadmap & Implementation Plan

> **Current Status:** Phase 0 (16-crate workspace + `tuetoken-core` + `tp-tokenizer` + `tp-unicode` + `tp-automata` + `tp-policy` + `tp-cli`) is complete and passing 85 workspace tests.

**Architecture:** [docs/ARCHITECTURE.md](file:///Users/apple/tokenpolicy/docs/ARCHITECTURE.md)

---

## Phase 1: Policy IR, Compiler & Deterministic VM (`tp-ir`, `tp-compiler`, `tp-vm`)

**Goal:** Compile declarative policies into a validated IR and execute them in a bounded-step deterministic bytecode VM.

1. **`tp-ir`**:
   - Define `PolicyProgram`, `Instruction` (`CheckMaxBytes`, `CheckMaxTokens`, `CheckSpecialTokens`, `RunGuard`, `MatchLiteralSet`, `MatchRegexSet`, `AssertProvenance`, `JumpIfMatched`, `HaltVerdict`), `CompiledRuleMeta`, and `IrError`.
   - Validate jump targets and bounded instruction counts (`max_steps`).
2. **`tp-compiler`**:
   - Compile `tp_policy::PolicyConfig` + `policies/{structural,injection,unicode,exfiltration,capability}/*.yaml` into `tp_ir::PolicyProgram` + prebuilt `tp_automata::{LiteralAutomaton, RegexAutomaton}`.
   - Add policy-pack loader and CLI `tokenpolicy compile` subcommand.
3. **`tp-vm`**:
   - Implement `Vm::execute(&self, program: &PolicyProgram, ctx: &EvalContext) -> Result<EvaluationResult, VmError>` with strict step-budget enforcement and Stage 3 re-evaluation opcode/pass.
   - Wire `tp-policy::PolicyEngine` to optionally execute via `tp-vm`.

**Exit Gate:** `cargo test -p tp-ir -p tp-compiler -p tp-vm`, plus `tp-policy` parity tests comparing direct `PolicyEngine` vs compiled `tp-vm` results.

---

## Phase 2: Provenance, Templates & Capability Guards (`tp-provenance`, `tp-template`, `tp-capability`)

**Goal:** Enforce structural boundaries and tool-call permissions based on span provenance.

1. **`tp-provenance`**:
   - Implement `TrustLevel` (`System > Developer > User > Retrieved > ToolOutput`), `SpanTag { start: usize, end: usize, trust: TrustLevel, source: String }`, and `ProvenanceMap` using `tp-tokenizer::encode_with_offsets` to map byte spans to token indices.
2. **`tp-template`**:
   - Implement safe chat-template assembly (`TemplateBuilder`) that tags each segment with `ProvenanceMap` and blocks or escapes injected role/special-token delimiters inside untrusted (`User` / `Retrieved` / `ToolOutput`) spans.
3. **`tp-capability`**:
   - Implement `CapabilityPolicy` (allowed tools, argument schema/pattern constraints, required minimum `TrustLevel` per tool) and `authorize_tool_call(call, provenance, policy) -> CapabilityDecision`.

**Exit Gate:** Unit & integration tests proving untrusted spans cannot inject `<|im_start|>`/`<|endoftext|>` or invoke privileged tools.

---

## Phase 3: Detectors, Inference & Policy Packs (`tp-inference`, `tp-detector`, `policies/`, `datasets/`)

**Goal:** Add multi-signal prompt-injection/exfiltration detection and curate offline policy packs & evaluation datasets.

1. **`tp-inference`**:
   - Implement pure-Rust feature extraction (token-entropy/perplexity proxies, character-class ratios, obfuscation density) and lightweight linear/threshold scorers.
2. **`tp-detector`**:
   - Combine `tp-automata` signature hits with `tp-inference` risk scores into `DetectorReport` (`injection`, `exfiltration`, `obfuscation` scores + matched spans).
3. **`policies/` & `datasets/`**:
   - Populate `policies/{structural,injection,unicode,exfiltration,capability}/` with curated YAML rule packs.
   - Populate `datasets/{benign,adversarial,multilingual}/` with offline JSONL test fixtures and an evaluation harness test in `tests/`.

**Exit Gate:** Dataset precision/recall regression suite in `tests/` passing offline.

---

## Phase 4: Gateway, Telemetry & Assurance (`tp-gateway`, `tp-telemetry`, `verification/`, `fuzz/`, `benches/`)

**Goal:** Productionize runtime serving, observability, formal verification, and fuzzing.

1. **`tp-telemetry`**:
   - Structured JSON audit records, verdict/rule-hit counters, and latency/token histograms.
2. **`tp-gateway`**:
   - HTTP/JSON request-response policy middleware integrating `tp-template`, `tp-policy`/`tp-vm`, `tp-detector`, `tp-capability`, and `tp-telemetry`.
3. **`verification/`, `fuzz/`, `benches/`, `examples/`**:
   - Add Kani proof harnesses in `verification/kani/` (bounded Stage 3 termination, `TueTokenizer` bounds safety, no-panic UTF-8/JSON checks).
   - Add `cargo-fuzz` targets in `fuzz/` for `TueTokenizer::from_json_bytes` and `PolicyEngine::evaluate`.
   - Add Criterion benchmarks in `benches/` for `tuetoken-core` throughput and `tp-automata` / `tp-policy` evaluation latency.
   - Add runnable examples in `examples/`.

**Exit Gate:** Clean `cargo test --workspace`, `cargo clippy --workspace`, `cargo deny check` (using `deny.toml`), fuzz smoke runs, and Kani checks.
