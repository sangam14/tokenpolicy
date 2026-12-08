use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;
use tp_capability::{CapabilityDecision, ToolCall};
use tp_tokenizer::Tokenizer;

use crate::{Gateway, GatewayRequest};

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

pub fn router<T: Tokenizer + 'static>(gateway: Arc<Gateway<T>>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/evaluate", post(evaluate::<T>))
        .route("/v1/tools/authorize", post(authorize_tool::<T>))
        .route("/v1/metrics", get(metrics::<T>))
        .with_state(gateway)
}

pub async fn serve<T: Tokenizer + 'static>(
    gateway: Arc<Gateway<T>>,
    listen_addr: &str,
) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    axum::serve(listener, router(gateway)).await
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn evaluate<T: Tokenizer + 'static>(
    State(gw): State<Arc<Gateway<T>>>,
    Json(req): Json<GatewayRequest>,
) -> impl IntoResponse {
    match gw.handle_prompt(&req) {
        Ok(resp) => {
            let status = if resp.allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            (status, Json(resp)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: err.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn authorize_tool<T: Tokenizer + 'static>(
    State(gw): State<Arc<Gateway<T>>>,
    Json(call): Json<ToolCall>,
) -> impl IntoResponse {
    let decision = gw.authorize_tool(&call);
    let status = match decision {
        CapabilityDecision::Allow => StatusCode::OK,
        CapabilityDecision::Deny { .. } => StatusCode::FORBIDDEN,
    };
    (status, Json(decision))
}

async fn metrics<T: Tokenizer + 'static>(State(gw): State<Arc<Gateway<T>>>) -> impl IntoResponse {
    Json(gw.telemetry().snapshot())
}
