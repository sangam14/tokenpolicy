use clap::{Parser, Subcommand};
use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tp_capability::CapabilityPolicy;
use tp_gateway::{Gateway, GatewayConfig};
use tp_ir::{ByteSpan, SecurityTokenStream, SpanAnnotation, TokenFlags};
use tp_policy::engine::{Finding, PolicyEngine};
use tp_policy::policy::{Action, GuardConfig, PolicyConfig, Verdict};
use tp_provenance::build_security_token_stream;
use tp_telemetry::TelemetrySink;
use tp_tokenizer::{ModelManifest, Tokenizer, TueTokenAdapter};
use tp_unicode::run_guards;
use tuetoken_core::TueTokenizer;

#[derive(Parser)]
#[command(
    name = "tokenpolicy",
    about = "Pure-Rust tokenizer-aware policy engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Evaluate text against a policy and tokenizer.
    Check {
        /// Path to HuggingFace tokenizer.json
        #[arg(long)]
        tokenizer: PathBuf,
        /// Optional model manifest JSON to verify tokenizer integrity
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Path to policy config (.json, .yaml/.yml, .toml)
        #[arg(long)]
        policy: PathBuf,
        /// Inline input text (reads stdin if neither --input nor --file is set)
        #[arg(long, conflicts_with = "file")]
        input: Option<String>,
        /// Path to input text file
        #[arg(long)]
        file: Option<PathBuf>,
        /// Include annotated Security-aware Token IR output
        #[arg(long)]
        ir: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect tokenization and Unicode guard diagnostics for text.
    Inspect {
        /// Path to HuggingFace tokenizer.json
        #[arg(long)]
        tokenizer: PathBuf,
        /// Optional model manifest JSON to verify tokenizer integrity
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Inline input text (reads stdin if neither --input nor --file is set)
        #[arg(long, conflicts_with = "file")]
        input: Option<String>,
        /// Path to input text file
        #[arg(long)]
        file: Option<PathBuf>,
        /// Include annotated Security-aware Token IR output
        #[arg(long)]
        ir: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Compile a policy config into a validated tp-ir PolicyProgram JSON.
    Compile {
        /// Path to policy config (.json, .yaml/.yml, .toml)
        #[arg(long)]
        policy: PathBuf,
        /// Optional HuggingFace tokenizer.json to extract special tokens
        #[arg(long)]
        tokenizer: Option<PathBuf>,
        /// Optional model manifest JSON to verify tokenizer integrity
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Start an HTTP gateway server enforcing TokenPolicy.
    Serve {
        /// Path to HuggingFace tokenizer.json
        #[arg(long)]
        tokenizer: PathBuf,
        /// Required model manifest JSON used to verify tokenizer integrity
        #[arg(long)]
        manifest: PathBuf,
        /// Path to policy config (.json, .yaml/.yml, .toml)
        #[arg(long)]
        policy: PathBuf,
        /// PEM certificate chain used for the TLS server
        #[arg(long, required = true)]
        tls_cert: PathBuf,
        /// PEM private key matching --tls-cert
        #[arg(long, required = true)]
        tls_key: PathBuf,
        /// Optional capability policy YAML/JSON file
        #[arg(long)]
        capability: Option<PathBuf>,
        /// Socket listen address
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Server-owned detector threshold in [0, 1]; omitted means report-only
        #[arg(long)]
        detector_block_threshold: Option<f64>,
        /// Maximum HTTP request body size in bytes
        #[arg(long, default_value_t = tp_gateway::http::DEFAULT_MAX_REQUEST_BYTES)]
        max_request_bytes: usize,
    },
}

#[derive(Serialize)]
struct CheckOutput {
    verdict: Verdict,
    sanitized_text: Option<String>,
    token_count: usize,
    byte_count: usize,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_ir: Option<SecurityTokenStream>,
}

#[derive(Serialize)]
struct InspectToken {
    id: u32,
    text: String,
    start: usize,
    end: usize,
}

#[derive(Serialize)]
struct InspectOutput {
    token_count: usize,
    byte_count: usize,
    tokens: Vec<InspectToken>,
    guard_findings: Vec<tp_unicode::GuardFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_ir: Option<SecurityTokenStream>,
}

fn read_input(input: Option<String>, file: Option<PathBuf>) -> Result<String, String> {
    if let Some(s) = input {
        return Ok(s);
    }
    if let Some(path) = file {
        return std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()));
    }
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    Ok(buf)
}

fn load_adapter(path: &PathBuf, manifest: Option<&PathBuf>) -> Result<TueTokenAdapter, String> {
    let raw_bytes =
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let core = TueTokenizer::from_json_bytes(&raw_bytes)
        .map_err(|e| format!("failed to load tokenizer {}: {e}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tuetoken")
        .to_string();
    let adapter = TueTokenAdapter::new(name, core);
    if let Some(manifest_path) = manifest {
        let m = ModelManifest::from_file(manifest_path)
            .map_err(|e| format!("failed to load manifest {}: {e}", manifest_path.display()))?;
        m.verify_bytes_and_tokenizer(&raw_bytes, &adapter)
            .map_err(|e| format!("manifest verification failed: {e}"))?;
    }
    Ok(adapter)
}

fn load_capability(path: Option<&PathBuf>) -> Result<CapabilityPolicy, String> {
    let Some(p) = path else {
        return Ok(CapabilityPolicy::default());
    };
    let s = std::fs::read_to_string(p)
        .map_err(|e| format!("failed to read capability {}: {e}", p.display()))?;
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "json" => serde_json::from_str(&s).map_err(|e| format!("capability JSON error: {e}")),
        "yaml" | "yml" => {
            serde_saphyr::from_str(&s).map_err(|e| format!("capability YAML error: {e}"))
        }
        other => Err(format!("unsupported capability format {other:?}")),
    }
}

fn run() -> Result<u8, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            tokenizer,
            manifest,
            policy,
            input,
            file,
            ir,
            json,
        } => {
            let adapter = load_adapter(&tokenizer, manifest.as_ref())?;
            let policy_cfg = PolicyConfig::from_file(&policy)
                .map_err(|e| format!("failed to load policy {}: {e}", policy.display()))?;
            let text = read_input(input, file)?;
            let engine = PolicyEngine::new(policy_cfg, adapter)
                .map_err(|e| format!("failed to initialize policy engine: {e}"))?;
            let res = engine
                .evaluate(&text)
                .map_err(|e| format!("evaluation error: {e}"))?;

            if json {
                let out_obj = CheckOutput {
                    verdict: res.verdict,
                    sanitized_text: res.sanitized_text,
                    token_count: res.token_count,
                    byte_count: res.byte_count,
                    findings: res.findings,
                    token_ir: if ir { Some(res.token_ir) } else { None },
                };
                let out = serde_json::to_string_pretty(&out_obj)
                    .map_err(|e| format!("JSON serialization error: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "verdict={:?} tokens={} bytes={} findings={}",
                    res.verdict,
                    res.token_count,
                    res.byte_count,
                    res.findings.len()
                );
                for f in &res.findings {
                    println!(
                        "  [stage {}] {} ({:?}): {}",
                        f.stage, f.rule_id, f.action, f.message
                    );
                }
                if let Some(ref s) = res.sanitized_text {
                    println!("sanitized_text: {s}");
                }
                if ir {
                    println!("token_ir:");
                    for t in &res.token_ir.tokens {
                        println!(
                            "  id={} surface={:?} [{}..{}] trust={:?} flags={:?} hits={:?}",
                            t.id,
                            t.surface,
                            t.span.start,
                            t.span.end,
                            t.trust,
                            t.flags.labels(),
                            t.rule_hits
                        );
                    }
                }
            }

            Ok(if res.verdict == Verdict::Block { 1 } else { 0 })
        }
        Commands::Inspect {
            tokenizer,
            manifest,
            input,
            file,
            ir,
            json,
        } => {
            let adapter = load_adapter(&tokenizer, manifest.as_ref())?;
            let text = read_input(input, file)?;
            let (ids, offsets) = adapter
                .encode_with_offsets(&text, false)
                .map_err(|e| format!("encode error: {e}"))?;

            let tokens: Vec<InspectToken> = ids
                .iter()
                .zip(offsets.iter())
                .map(|(&id, &(start, end))| InspectToken {
                    id,
                    text: adapter
                        .id_to_token(id)
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("<id:{id}>")),
                    start,
                    end,
                })
                .collect();

            let diag_cfg = GuardConfig {
                zero_width: Action::Warn,
                bidi_override: Action::Warn,
                control_chars: Action::Warn,
                excessive_combining: Action::Warn,
                max_combining_marks: 4,
                tag_chars: Action::Warn,
                soft_hyphens: Action::Warn,
                confusables: Action::Warn,
                normalize_nfkc: false,
            };
            let guard_report = run_guards(&text, &diag_cfg);

            let token_ir = if ir {
                let mut annotations = Vec::new();
                for gf in &guard_report.findings {
                    let rule_id = format!("guard.{}", gf.kind.rule_id_suffix());
                    for &(s, e) in &gf.spans {
                        annotations.push(SpanAnnotation {
                            span: ByteSpan::new(s, e),
                            flags: TokenFlags::UNICODE_OBFUSCATED,
                            rule_id: Some(rule_id.clone()),
                        });
                    }
                }
                Some(
                    build_security_token_stream(&adapter, &text, false, None, &annotations)
                        .map_err(|e| format!("token IR error: {e}"))?,
                )
            } else {
                None
            };

            let out = InspectOutput {
                token_count: tokens.len(),
                byte_count: text.len(),
                tokens,
                guard_findings: guard_report.findings,
                token_ir,
            };

            if json {
                let s = serde_json::to_string_pretty(&out)
                    .map_err(|e| format!("JSON serialization error: {e}"))?;
                println!("{s}");
            } else {
                println!(
                    "tokens={} bytes={} guard_findings={}",
                    out.token_count,
                    out.byte_count,
                    out.guard_findings.len()
                );
                for t in &out.tokens {
                    println!("  {}: {:?} [{}..{}]", t.id, t.text, t.start, t.end);
                }
                for gf in &out.guard_findings {
                    println!("  [guard {:?}] {}", gf.kind, gf.message);
                }
                if let Some(ref stream) = out.token_ir {
                    println!("token_ir:");
                    for t in &stream.tokens {
                        println!(
                            "  id={} surface={:?} [{}..{}] trust={:?} flags={:?} hits={:?}",
                            t.id,
                            t.surface,
                            t.span.start,
                            t.span.end,
                            t.trust,
                            t.flags.labels(),
                            t.rule_hits
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Compile {
            policy,
            tokenizer,
            manifest,
            out,
        } => {
            let specials = match tokenizer {
                Some(ref tok_path) => load_adapter(tok_path, manifest.as_ref())?
                    .special_tokens()
                    .to_vec(),
                None => Vec::new(),
            };
            let prog = tp_compiler::load_and_compile_file(&policy, &specials)
                .map_err(|e| format!("compile error: {e}"))?;
            let json = serde_json::to_string_pretty(&prog)
                .map_err(|e| format!("JSON serialization error: {e}"))?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, json)
                    .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            } else {
                println!("{json}");
            }
            Ok(0)
        }
        Commands::Serve {
            tokenizer,
            manifest,
            policy,
            tls_cert,
            tls_key,
            capability,
            listen,
            detector_block_threshold,
            max_request_bytes,
        } => {
            let adapter = load_adapter(&tokenizer, Some(&manifest))?;
            let policy_cfg = PolicyConfig::from_file(&policy)
                .map_err(|e| format!("failed to load policy {}: {e}", policy.display()))?;
            let cap_cfg = load_capability(capability.as_ref())?;
            let telemetry = Arc::new(TelemetrySink::new());
            let gw = Arc::new(
                Gateway::new_with_config(
                    policy_cfg,
                    cap_cfg,
                    adapter,
                    telemetry,
                    GatewayConfig {
                        detector_block_threshold,
                    },
                )
                .map_err(|e| format!("gateway init error: {e}"))?,
            );

            let rt =
                tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime error: {e}"))?;
            rt.block_on(tp_gateway::http::serve_pq_tls(
                gw,
                &listen,
                tp_gateway::http::HttpConfig { max_request_bytes },
                &tls_cert,
                &tls_key,
            ))
            .map_err(|e| format!("server error: {e}"))?;
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
