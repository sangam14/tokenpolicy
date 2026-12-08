# TokenPolicy

> **Ordinary tokenizers produce token IDs. TokenPolicy produces token IDs accompanied by security metadata.**

**TokenPolicy** is a pure-Rust, zero-PyO3, tokenizer-aware security and policy engine for LLM inputs, templates, and tool capabilities. It embeds `tuetoken-core` — a PyO3-free, MIT-licensed fork of [`tuetoken-org/tuetoken`](https://github.com/tuetoken-org/tuetoken) — behind a backend-agnostic `Tokenizer` trait (`tp-tokenizer`), and enforces policies across a 16-crate workspace.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full dependency DAG and pipeline diagrams.
Read the [threat model](docs/THREAT_MODEL.md), [tokenizer integration guide](docs/TOKENIZER_INTEGRATIONS.md), and [API stability policy](docs/API_STABILITY.md) before deploying or integrating a backend.

## Core Innovation: Security-Aware Token IR

Instead of returning bare integer IDs (`Vec<u32>`), TokenPolicy emits a **`SecurityTokenStream`** (`tp-ir`) where every `SecurityToken` pairs:

- **`id` & `surface`**: Tokenizer ID and decoded/vocabulary surface
- **`span`**: UTF-8 byte range `ByteSpan { start, end }`
- **`trust`**: Provenance `TrustLevel` (`System > Developer > User > Retrieved > ToolOutput`)
- **`flags`**: `TokenFlags` (`SPECIAL`, `UNICODE_OBFUSCATED`, `PATTERN_MATCHED`, `SANITIZED`, `CROSSES_TRUST_BOUNDARY`)
- **`rule_hits`**: Deduplicated Stage 1 guard and Stage 2/3 rule IDs overlapping the token

## How Evaluation Works (3 Stages)

1. **Stage 1 — Unicode & Obfuscation Guards (`tp-unicode`)**: Scans/strips zero-width characters, bidirectional overrides, disallowed control characters, and excessive combining marks *before* pattern rules run, recording working-text spans/edit points.
2. **Stage 2 — Automata, Budgets & Special Tokens (`tp-automata`, `tp-policy`, `tp-vm`)**: Evaluates `max_bytes`, `max_tokens`, restricted special tokens, `LiteralAutomaton` (`aho-corasick` leftmost-longest), and `RegexAutomaton` (`RegexSet` + literal `NoExpand` replacement).
3. **Stage 3 — Post-Sanitization Re-Evaluation**: Whenever Stage 2 mutates text, the engine re-tokenizes and re-checks budgets/rules once (bounded). A resulting violation follows its configured action (`Block`, `Warn`, or `Allow`); `Warn` and `Allow` are not hard enforcement. Cross-trust boundary tokens (`CROSSES_TRUST_BOUNDARY`) are flagged and optionally blocked (`block_cross_boundary_tokens`).

## Intended Use Case

TokenPolicy is a pre-model policy gate for Rust LLM applications that need to
inspect user prompts and authorize agent tool calls before the application
forwards a prompt to a model or executes a tool. Its tokenizer-aware budgets,
configured text rules, Unicode guards, and provenance-aware token stream are
useful when an application needs explicit, inspectable decisions rather than
only a generic moderation score.

A typical integration is:

1. The application authenticates the user and sends the prompt to
   `/v1/evaluate`.
2. If the response is allowed, the application forwards its returned
   `rendered_prompt` to its chosen model provider.
3. Before executing an agent tool call, the application checks it with
   `/v1/tools/authorize` and still owns the actual execution and side effects.

This is an application-controlled policy component, not a transparent model
proxy or a complete prompt-injection defense. The detector is heuristic, tool
execution is not sandboxed, and the HTTP service does not provide application
authentication. See the [threat model](docs/THREAT_MODEL.md) and keep the
service behind an authenticated ingress.

## vLLM and Transformers

Install upstream `tuetoken` in your inference environment to use its tokenizer
with stock vLLM or Hugging Face Transformers. See the
[vLLM and Transformers setup](docs/TOKENIZER_INTEGRATIONS.md#vllm-and-transformers-with-tuetoken)
for the launch options and how to pair them with TokenPolicy's Rust policy gate.

## 16-Crate Workspace

| Crate | Responsibility |
|-------|----------------|
| `tuetoken-core` | Pure-Rust BPE engine (`TueTokenizer`), byte offsets, and vocabulary APIs (`MIT`, `Copyright (c) 2026 Vadim Borisov`) |
| `tp-tokenizer` | Backend-agnostic `Tokenizer` trait + optional `TueTokenAdapter` (`tuetoken` feature) |
| `tp-unicode` | Stage 1 Unicode/obfuscation scanner & sanitizer + `Action` / `GuardConfig` |
| `tp-automata` | Single-pass `LiteralAutomaton` (`aho-corasick`) and `RegexAutomaton` (`RegexSet`) with edit-span tracking |
| `tp-ir` | Security-aware Token IR (`SecurityTokenStream`, `TokenFlags`, `TrustLevel`, `remap_span`) & `PolicyProgram` bytecode IR |
| `tp-provenance` | `ProvenanceMap`, `crosses_trust_boundary`, edit remapping, and `build_security_token_stream` |
| `tp-policy` | JSON/YAML/TOML `PolicyConfig` loader, opt-in `builtin_rules()`, and 3-stage `PolicyEngine` |
| `tp-compiler` | Compiles `PolicyConfig` + tokenizer special tokens into validated `tp-ir::PolicyProgram` |
| `tp-vm` | Deterministic bounded-step bytecode VM (`CompiledProgram`, `Vm`) with `PolicyEngine` parity |
| `tp-template` | ChatML `TemplateBuilder` with `ProvenanceMap` tagging and `DelimiterInjection` blocking |
| `tp-capability` | `CapabilityGuard` enforcing tool allowlists, minimum `TrustLevel`, and denied argument regexes |
| `tp-inference` | Pure-Rust text feature extraction (`TextFeatures`) and `LinearScorer` |
| `tp-detector` | Multi-signal injection, exfiltration, and obfuscation risk scoring (`Detector`) |
| `tp-telemetry` | Thread-safe `TelemetrySink` with consistent counters and bounded recent `AuditEvent` history |
| `tp-gateway` | End-to-end `Gateway` combining `PolicyEngine`, `Detector`, `TemplateBuilder`, `CapabilityGuard`, and `TelemetrySink` |
| `tp-cli` | `tokenpolicy` CLI (`check`, `inspect`, `compile`, `--ir`, `--json`) |

Additional workspace directories:
- `policies/{structural,injection,unicode,exfiltration,capability}/` — curated YAML policy packs
- [`datasets/`](datasets/README.md) — offline JSONL fixtures and a Prompt Injection v3 benign sample
- `models/manifests/` — tokenizer model manifest metadata
- `verification/{kani,verus,lean}/` — Kani proof harness, Verus specification, and a Lean 4 Stage 3 model
- `fuzz/`, `benches/`, `examples/` — `cargo-fuzz` targets, benchmark placeholder, and CLI usage example

## Roadmap to Adoption

This is a proposed sequence, not a dated commitment. Recognition as useful
security middleware should come from reproducible evidence and real
integrations, not feature count.

1. **Validate one narrow workflow:** publish a runnable Rust example that
   checks a prompt and gates a tool call using a real tokenizer backend; get
   feedback from a small number of application teams.
2. **Publish evidence:** maintain benign and adversarial evaluation sets,
   report false-positive and false-negative results by scenario, and publish
   reproducible latency and memory benchmarks. Arrange an independent review
   of the threat model and security-sensitive code.
3. **Close production gaps:** prioritize durable/exportable audit sinks,
   deployment guidance for authentication and rate limits, certificate
   rotation, and clear API/semver guarantees based on pilot feedback.
4. **Make adoption easy:** publish versioned crates and API docs, maintain
   tokenizer and framework integration examples, provide a security reporting
   process, and keep releases and evaluation results reproducible.

The near-term success criterion is a documented integration that teams can
evaluate against their own traffic—not a claim that TokenPolicy prevents all
prompt injection.

## Quick Start

### Run the Workspace Test Suite

```bash
cargo test --workspace
```

Verify feature isolation (pure-Rust library crates without `tuetoken-core`) and zero `pyo3` dependencies:

```bash
cargo check -p tp-tokenizer --no-default-features
cargo check -p tp-policy --no-default-features
cargo check -p tp-gateway --no-default-features
cargo tree --workspace | grep -i pyo3 || echo "NO_PYO3"
```

### Lean 4 model checks

The standalone [`verification/lean`](verification/lean/) Lake project formalizes
the gateway's Stage 3 re-evaluation control flow. It pins Lean 4.19.0 in
`lean-toolchain`; `lake build` passed with that toolchain:

```bash
cd verification/lean
lake build
```

These proofs establish properties of the Lean reference model, not the Rust
implementation itself. Keep the model aligned with the Rust code; workspace
tests and the existing Kani harness exercise Rust code, while the Verus file
remains a separate specification.

### Playground

![TokenPolicy Playground showing a categorized redaction rule, highlighted token IDs, and the sanitized result](docs/assets/playground.jpg)

Run the browser playground with the bundled demo tokenizer.

```bash
cargo run --locked -p tp-cli -- playground \
  --model 'Mini BPE=crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json' \
  --corpus datasets/benign/prompt-injection-v3.jsonl
```

Open [the local playground](http://127.0.0.1:8081). Enter text or multiple
messages to see byte spans, token IDs, policy findings, and sanitization.
Select a token ID to highlight the corresponding text. IDs that form one
visible character share a highlight and keep their individual byte spans in
the token table. **Build policy** adds category labels to custom rules and
exports a CLI-compatible JSON policy. Each message is checked separately and
counts exclude model chat templates.
Add a real model by repeating `--model` with a name and a local
`tokenizer.json` file or [snapshot directory](docs/TOKENIZER_INTEGRATIONS.md#cli-workflows-with-a-real-model).
The playground binds to loopback and loads tokenizer assets without model
weights or inference runtimes.

### CLI Usage (`tokenpolicy`)

For a real model, follow the [Qwen3-8B CLI walkthrough](docs/TOKENIZER_INTEGRATIONS.md#cli-workflows-with-a-real-model)
to pin a model snapshot, create a manifest, check a token budget, and round-trip
token IDs. The examples below use the bundled tokenizer fixture.

```bash
# Check input against a policy, verifying the tokenizer against a model manifest
cargo run -p tp-cli -- check \
  --tokenizer crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json \
  --manifest models/manifests/mini_bpe_manifest.json \
  --policy policies/injection/default.yaml \
  --input "hello" \
  --ir --json

# Start the HTTP gateway server (POST /v1/evaluate, /v1/tools/authorize, GET /health, /v1/metrics)
cargo run -p tp-cli -- serve \
  --tokenizer crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json \
  --manifest models/manifests/mini_bpe_manifest.json \
  --policy policies/injection/default.yaml \
  --capability policies/capability/default.yaml \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/private-key.pem \
  --listen 127.0.0.1:8080

# Inspect tokens, byte offsets, Unicode guards, and Token IR
cargo run -p tp-cli -- inspect \
  --tokenizer crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json \
  --input $'ig\u200bnore' \
  --ir --json

# Compile a policy config into a validated tp-ir PolicyProgram JSON
cargo run -p tp-cli -- compile \
  --policy policies/injection/default.yaml \
  --tokenizer crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json
```

The HTTP service defaults to detector report-only mode and accepts only
`request_id` and `user_prompt` for evaluation. Detector blocking is configured
server-side with `--detector-block-threshold`; evaluate any threshold against
application data first. The CLI server requires TLS 1.3 with the
`X25519MLKEM768` hybrid post-quantum key exchange and AES-256-GCM; it does not
fall back to classical-only key exchange. Clients without that hybrid group
cannot connect. TLS certificate signatures remain classical, so this protects
session key establishment against harvest-now/decrypt-later attacks but does
not provide post-quantum peer authentication. The service has no application
authentication, so keep it private behind a trusted ingress that authenticates
callers and restricts access to `/v1/metrics`. The library's plain HTTP
`serve_with_config` path is intended only behind a trusted TLS-terminating
ingress.

CLI `check` exit codes:
- `0` — `allow`, `warn`, or `sanitize` (after Stage 3 passes)
- `1` — `block`
- `2` — config, tokenizer, or I/O error

### Library Example

```rust
use tp_policy::engine::PolicyEngine;
use tp_policy::policy::PolicyConfig;
use tp_tokenizer::TueTokenAdapter;
use tuetoken_core::TueTokenizer;

let core = TueTokenizer::from_file("crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json")?;
let adapter = TueTokenAdapter::new("mini-bpe", core);
let policy = PolicyConfig::from_file("policies/injection/default.yaml")?;

let engine = PolicyEngine::new(policy, adapter)?;
let result = engine.evaluate("hello")?;

println!("verdict={:?} tokens={}", result.verdict, result.token_count);
for tok in &result.token_ir.tokens {
    println!("{:?} {}..{} {:?} {:?}", tok.id, tok.span.start, tok.span.end, tok.trust, tok.flags);
}
```

## License & Attribution

- Workspace crates (`tp-*`) are licensed under the [MIT License](LICENSE).
- `crates/tuetoken-core` is forked from [`tuetoken-org/tuetoken`](https://github.com/tuetoken-org/tuetoken) with all PyO3 bindings removed and preserves its [MIT License](crates/tuetoken-core/LICENSE) (`Copyright (c) 2026 Vadim Borisov`).
- `deny.toml` explicitly forbids `pyo3`, `pyo3-ffi`, and `pyo3-build-config`.
- Each crate has a crate-level `README.md`; workspace compatibility expectations are in [docs/API_STABILITY.md](docs/API_STABILITY.md).
