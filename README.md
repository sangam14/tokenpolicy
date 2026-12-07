# TokenPolicy

Pure-Rust, tokenizer-aware policy engine and CLI backed by `tuetoken-core` (a PyO3-free MIT-licensed fork of `tuetoken-org/tuetoken`).

## Workspace Layout

- `crates/tuetoken-core`: Pure-Rust BPE engine, byte-offset tracking, and vocabulary APIs
- `crates/tp-tokenizer`: Backend-agnostic `Tokenizer` trait + `TueTokenAdapter`
- `crates/tp-unicode`: Stage 1 Unicode & obfuscation guards
- `crates/tp-automata`: Multi-pattern `AhoCorasick` and `RegexSet` automata
- `crates/tp-policy`: Policy config loader (JSON/YAML/TOML) and 3-stage `PolicyEngine`
- `crates/tp-cli`: `tokenpolicy` CLI (`check`, `inspect`)
- `crates/tp-{ir,compiler,vm,provenance,template,detector,inference,gateway,capability,telemetry}`: Modular subsystem crates

## Quick Start

```bash
cargo test --workspace
cargo run -p tp-cli -- check --tokenizer <tokenizer.json> --policy <policy.yaml> --input "hello"
```
