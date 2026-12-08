# Security-Aware Token IR Design

**Date:** 2026-12-08
**Status:** Draft (pending approval)

## Intent & Why

Ordinary tokenizers emit bare integer token IDs (`Vec<u32>`), throwing away origin, structural trust, obfuscation history, and policy context at the very moment text enters an LLM pipeline. **Security-aware Token IR** (`SecurityTokenStream` in `tp-ir`) makes TokenPolicy's central output a stream of annotated tokens where **every token ID is paired with its exact byte span, provenance trust level, security flags, and matched rule/guard attributions**.

## Goals

1. **Canonical IR Types in `tp-ir`:**
   - `TrustLevel`: `System < Developer < User < Retrieved < ToolOutput` (ordered trust hierarchy, re-exported by `tp-provenance` for zero circular dependencies).
   - `ByteSpan { start: usize, end: usize }` with `overlaps(&self, other: &ByteSpan) -> bool` and `contains(&self, other: &ByteSpan) -> bool`.
   - `TokenFlags`: structured/serializable bitflag wrapper with:
     - `SPECIAL` (`is_special_token` or restricted special-token match)
     - `UNICODE_OBFUSCATED` (byte span overlapped a Stage 1 `tp-unicode` finding)
     - `PATTERN_MATCHED` (byte span overlapped a Stage 2/3 `tp-automata` literal or regex match)
     - `SANITIZED` (token lies within or spans a Stage 1/2 sanitized region)
     - `CROSSES_TRUST_BOUNDARY` (one BPE token spans two or more distinct `TrustLevel` segments in `ProvenanceMap` — critical for detecting BPE token smuggling across role/context boundaries!)
   - `SecurityToken`: `{ id: u32, surface: String, span: ByteSpan, trust: TrustLevel, flags: TokenFlags, rule_hits: Vec<String> }`.
   - `SecurityTokenStream`: `{ tokens: Vec<SecurityToken>, text_len: usize, max_trust_risk: TrustLevel }` plus helper queries (`cross_boundary_tokens()`, `flagged_tokens()`, `tokens_with_flag(...)`, `to_ids()`).
2. **Span-Level Attribution from `tp-unicode` & `tp-automata`:**
   - `tp-unicode`: `GuardFinding` gains `spans: Vec<(usize, usize)>` (exact byte ranges in the working text: for `Sanitize` deletions, mapped zero-length `(pos, pos)` points in working text; for `Warn`/`Block`, byte ranges in working text). *(Design call: non-empty spans `[a, b)` match tokens by half-open overlap `a < tok.end && tok.start < b`; zero-length deletion points `(pos, pos)` attach deterministically to the token where `tok.start <= pos && pos < tok.end`, or `tok.end == text_len` at EOF.)*
   - `tp-automata`: `LiteralAutomaton::matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)>` (`(pattern_idx, start, end)`) and `RegexAutomaton::matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)>` (`(pattern_idx, start, end)`), so every rule match pins exact byte intervals onto overlapping tokens.
3. **Token-IR-Aware Policy, Provenance & Boundary Enforcement:**
   - `PolicyEngine` (`tp-policy`) and `Vm` (`tp-vm`) expose `evaluate_with_provenance(&self, input: &str, provenance: Option<&ProvenanceMap>) -> Result<EvaluationResult, ...>` (keeping `evaluate(&self, input: &str)` defaulting to `TrustLevel::User` over `[0..input.len())`).
   - `EvaluationResult` and `VmResult` include `token_ir: SecurityTokenStream`, populated using `tokenizer.encode_with_offsets(..., false)` (falling back gracefully to whole-input spans if a custom `Tokenizer` doesn't implement offsets).
   - Optional policy control `block_cross_boundary_tokens: bool` (in `PolicyConfig`) blocks inputs where tokenization produces any token with `TokenFlags::CROSSES_TRUST_BOUNDARY`.
4. **End-to-End Integration (`tp-gateway` & `tp-cli`):**
   - `tp-gateway`: Keeps evaluating `req.user_prompt` via `PolicyEngine` (producing `policy_result.token_ir`), renders the ChatML prompt via `TemplateBuilder`, and builds `rendered_token_ir: Option<SecurityTokenStream>` over `(rendered.text, rendered.provenance)` using `encode_with_offsets(..., true)` to enforce `CROSSES_TRUST_BOUNDARY` across `System`/`User` boundaries (returning `rendered_token_ir: None` if blocked prior to rendering).
   - `tp-cli`: `tokenpolicy check --ir --json` and `tokenpolicy inspect --ir --json` emit the full `SecurityTokenStream` (each token ID alongside its `surface`, `span`, `trust`, `flags`, and `rule_hits`).

## Non-Goals

- Changing the 16-crate workspace directory structure (no 17th crate).
- Training custom ML classifiers on token IR (left for future `tp-inference` models).
- Breaking existing `evaluate(&input)` callers (keep `evaluate(&input)` working seamlessly as a wrapper with default `User` provenance).

## Constraints

- Pure Rust, zero `pyo3` (`deny.toml` compliant).
- Acyclic 16-crate DAG preserved (`tp-ir` sits below `tp-provenance`, `tp-policy`, `tp-vm`, `tp-compiler`).
- All existing 100+ workspace tests continue to pass, plus dedicated Token IR unit/integration tests and `PolicyEngine` vs `Vm` parity tests.

## Approaches Considered

1. **Unify `tp-ir` as the Central Token + Policy IR Spine — Picked**
   - Houses both `SecurityTokenStream` and `PolicyProgram` in `tp-ir` (moving `TrustLevel` into `tp-ir` and re-exporting it in `tp-provenance`), keeping the 16-crate DAG clean and acyclic.
2. **Add a 17th `tp-token-ir` Crate**
   - Splits IR definitions across two crates and alters the 16-crate layout.
