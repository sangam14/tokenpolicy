use clap::{Parser, Subcommand};
use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use tp_ir::{ByteSpan, SecurityTokenStream, SpanAnnotation, TokenFlags};
use tp_policy::engine::PolicyEngine;
use tp_policy::policy::{Action, GuardConfig, PolicyConfig, Verdict};
use tp_provenance::build_security_token_stream;
use tp_tokenizer::{Tokenizer, TueTokenAdapter};
use tp_unicode::{run_guards, GuardFinding, GuardKind};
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
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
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
    guard_findings: Vec<GuardFinding>,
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

fn load_adapter(path: &PathBuf) -> Result<TueTokenAdapter, String> {
    let core = TueTokenizer::from_file(path)
        .map_err(|e| format!("failed to load tokenizer {}: {e}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tuetoken")
        .to_string();
    Ok(TueTokenAdapter::new(name, core))
}

fn run() -> Result<u8, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            tokenizer,
            policy,
            input,
            file,
            ir,
            json,
        } => {
            let adapter = load_adapter(&tokenizer)?;
            let policy_cfg = PolicyConfig::from_file(&policy)
                .map_err(|e| format!("failed to load policy {}: {e}", policy.display()))?;
            let text = read_input(input, file)?;
            let engine = PolicyEngine::new(policy_cfg, adapter)
                .map_err(|e| format!("failed to initialize policy engine: {e}"))?;
            let res = engine
                .evaluate(&text)
                .map_err(|e| format!("evaluation error: {e}"))?;

            if json {
                let out = serde_json::to_string_pretty(&res)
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
            input,
            file,
            ir,
            json,
        } => {
            let adapter = load_adapter(&tokenizer)?;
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
            };
            let guard_report = run_guards(&text, &diag_cfg);

            let token_ir = if ir {
                let mut annotations = Vec::new();
                for gf in &guard_report.findings {
                    let suffix = match gf.kind {
                        GuardKind::ZeroWidth => "zero_width",
                        GuardKind::BidiOverride => "bidi_override",
                        GuardKind::ControlChar => "control_char",
                        GuardKind::ExcessiveCombining => "excessive_combining",
                    };
                    let rule_id = format!("guard.{suffix}");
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
            out,
        } => {
            let specials = match tokenizer {
                Some(ref tok_path) => load_adapter(tok_path)?.special_tokens().to_vec(),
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
