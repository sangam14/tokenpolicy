use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, net::SocketAddr, path::Path, sync::Arc};
use tokio::{net::TcpListener, sync::Semaphore};
use tp_policy::{
    engine::{Finding, PolicyEngine},
    policy::Verdict,
};
use tp_tokenizer::TueTokenAdapter;

use crate::{inspect_tokens, load_adapter, InspectToken};

mod policy;

const MAX_TEXT_BYTES: usize = 16_384;
const MAX_MESSAGES: usize = 12;
const MAX_VISIBLE_TOKENS: usize = 512;
const MAX_CORPUS_BYTES: u64 = 256 * 1024;
const MAX_CORPUS_PROMPTS: usize = 512;

type Engine = PolicyEngine<Arc<TueTokenAdapter>>;

struct Model {
    name: String,
    prompt_safety: Engine,
    structural: Engine,
}

struct Playground {
    models: Vec<Model>,
    corpus: Vec<CorpusPrompt>,
    workers: Arc<Semaphore>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Preset {
    PromptSafety,
    Structural,
    Custom,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalysisRequest {
    model: usize,
    policy: Preset,
    custom_policy: Option<policy::Draft>,
    messages: Vec<String>,
}

#[derive(Serialize)]
struct MessageAnalysis {
    token_count: usize,
    byte_count: usize,
    tokens: Vec<InspectToken>,
    verdict: Verdict,
    findings: Vec<Finding>,
    sanitized_text: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct CorpusPrompt {
    text: String,
    label: String,
}

#[derive(Serialize)]
struct PlaygroundConfig {
    models: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    corpus: Vec<CorpusPrompt>,
    max_text_bytes: usize,
    max_messages: usize,
    policy_categories: &'static [policy::Category],
    max_policy_rules: usize,
}

pub(super) async fn serve(
    specs: Vec<String>,
    corpus_path: Option<&Path>,
    listen: SocketAddr,
) -> Result<(), String> {
    if !listen.ip().is_loopback() {
        return Err("the playground listen address must be a loopback address".into());
    }

    let corpus = match corpus_path {
        Some(path) => load_corpus(path)?,
        None => Vec::new(),
    };
    let mut models = Vec::<Model>::new();
    for spec in &specs {
        let (name, path) = spec
            .split_once('=')
            .filter(|(name, path)| !name.trim().is_empty() && !path.is_empty())
            .ok_or_else(|| "--model expects NAME=PATH".to_string())?;
        if models.iter().any(|model| model.name == name) {
            return Err(format!("duplicate playground model name {name:?}"));
        }
        let tokenizer = Arc::new(load_adapter(Path::new(path), None)?);
        models.push(Model {
            name: name.into(),
            prompt_safety: PolicyEngine::new(policy::prompt_safety(), Arc::clone(&tokenizer))
                .map_err(|error| format!("failed to build prompt safety policy: {error}"))?,
            structural: PolicyEngine::new(policy::structural(), tokenizer)
                .map_err(|error| format!("failed to build structural policy: {error}"))?,
        });
    }

    let workers = std::thread::available_parallelism().map_or(1, |count| count.get().min(4));
    let state = Arc::new(Playground {
        models,
        corpus,
        workers: Arc::new(Semaphore::new(workers)),
    });
    let router = Router::new()
        .route("/", get(index))
        .route("/playground.css", get(styles))
        .route("/playground.js", get(script))
        .route("/token-groups.js", get(token_groups))
        .route("/api/config", get(config))
        .route("/api/analyze", post(analyze))
        .route("/api/policy", post(export_policy))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(state);

    let listener = TcpListener::bind(listen)
        .await
        .map_err(|error| format!("failed to bind playground to {listen}: {error}"))?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    eprintln!("TokenPolicy Playground is running at http://{address}");
    axum::serve(listener, router)
        .await
        .map_err(|error| format!("playground server error: {error}"))
}

fn load_corpus(path: &Path) -> Result<Vec<CorpusPrompt>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_CORPUS_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("failed to read corpus {}: {error}", path.display()))?;
    if bytes.len() as u64 > MAX_CORPUS_BYTES {
        return Err(format!("corpus {} exceeds 256 KiB", path.display()));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| format!("corpus {} must be UTF-8: {error}", path.display()))?;
    let mut prompts = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let prompt: CorpusPrompt = serde_json::from_str(line)
            .map_err(|error| format!("corpus {} line {}: {error}", path.display(), index + 1))?;
        if prompt.text.trim().is_empty()
            || prompt.text.len() > MAX_TEXT_BYTES
            || prompt.label.trim().is_empty()
            || prompt.label.len() > 64
        {
            return Err(format!(
                "corpus {} line {} needs a nonempty prompt (up to 16 KiB) and label (up to 64 bytes)",
                path.display(), index + 1
            ));
        }
        if prompts.len() >= MAX_CORPUS_PROMPTS {
            return Err(format!("corpus {} exceeds 512 prompts", path.display()));
        }
        prompts.push(prompt);
    }
    if prompts.is_empty() {
        return Err(format!("corpus {} contains no prompts", path.display()));
    }
    Ok(prompts)
}

async fn index() -> impl IntoResponse {
    (
        [(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )],
        Html(include_str!("../playground/index.html")),
    )
}

async fn styles() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../playground/playground.css"),
    )
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../playground/playground.js"),
    )
}

async fn token_groups() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../playground/token-groups.js"),
    )
}

async fn config(State(state): State<Arc<Playground>>) -> Json<PlaygroundConfig> {
    Json(PlaygroundConfig {
        models: state
            .models
            .iter()
            .map(|model| model.name.clone())
            .collect(),
        corpus: state.corpus.clone(),
        max_text_bytes: MAX_TEXT_BYTES,
        max_messages: MAX_MESSAGES,
        policy_categories: policy::CATEGORIES,
        max_policy_rules: policy::MAX_RULES,
    })
}

async fn analyze(
    State(state): State<Arc<Playground>>,
    Json(request): Json<AnalysisRequest>,
) -> Response {
    if request.model >= state.models.len() {
        return error(StatusCode::BAD_REQUEST, "Choose a loaded tokenizer.");
    }
    if request.messages.is_empty() || request.messages.len() > MAX_MESSAGES {
        return error(StatusCode::BAD_REQUEST, "Enter between 1 and 12 messages.");
    }
    if matches!(request.policy, Preset::Custom) != request.custom_policy.is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "Select Custom policy to use a policy draft.",
        );
    }
    let total_bytes: usize = request.messages.iter().map(String::len).sum();
    if total_bytes > MAX_TEXT_BYTES {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Keep the total input under 16 KiB.",
        );
    }
    let Ok(permit) = Arc::clone(&state.workers).try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "The playground is busy. Try again.",
        );
    };

    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let model = &state.models[request.model];
        let custom_engine;
        let engine = match request.policy {
            Preset::PromptSafety => &model.prompt_safety,
            Preset::Structural => &model.structural,
            Preset::Custom => {
                let Some(draft) = request.custom_policy else {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "A custom policy draft is required.",
                    );
                };
                let config = match draft.into_config() {
                    Ok(config) => config,
                    Err(message) => return error(StatusCode::BAD_REQUEST, &message),
                };
                custom_engine = match Engine::new(config, Arc::clone(model.structural.tokenizer()))
                {
                    Ok(engine) => engine,
                    Err(error_value) => {
                        return error(StatusCode::BAD_REQUEST, &error_value.to_string())
                    }
                };
                &custom_engine
            }
        };
        let result = request
            .messages
            .iter()
            .map(|text| inspect_message(engine, text))
            .collect::<Result<Vec<_>, _>>();
        match result {
            Ok(messages) => Json(messages).into_response(),
            Err(message) => {
                eprintln!("playground analysis failed: {message}");
                error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The tokenizer could not analyze this input.",
                )
            }
        }
    })
    .await
    {
        Ok(response) => response,
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Analysis did not complete.",
        ),
    }
}

async fn export_policy(
    State(state): State<Arc<Playground>>,
    Json(draft): Json<policy::Draft>,
) -> Response {
    let Ok(permit) = Arc::clone(&state.workers).try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "The playground is busy. Try again.",
        );
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let config = match draft.into_config() {
            Ok(config) => config,
            Err(message) => return error(StatusCode::BAD_REQUEST, &message),
        };
        match config.validate() {
            Ok(()) => Json(config).into_response(),
            Err(error_value) => error(StatusCode::BAD_REQUEST, &error_value.to_string()),
        }
    })
    .await
    {
        Ok(response) => response,
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Policy export did not complete.",
        ),
    }
}

fn inspect_message(engine: &Engine, text: &str) -> Result<MessageAnalysis, String> {
    let mut tokens = inspect_tokens(engine.tokenizer(), text)?;
    let token_count = tokens.len();
    tokens.truncate(MAX_VISIBLE_TOKENS);
    let evaluation = engine.evaluate(text).map_err(|error| error.to_string())?;
    Ok(MessageAnalysis {
        token_count,
        byte_count: text.len(),
        tokens,
        verdict: evaluation.verdict,
        findings: evaluation.findings,
        sanitized_text: evaluation.sanitized_text,
    })
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error": message}))).into_response()
}
