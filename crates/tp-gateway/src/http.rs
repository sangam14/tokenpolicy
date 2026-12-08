use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
#[cfg(feature = "pq-tls")]
use std::io::{Error, ErrorKind};
#[cfg(feature = "pq-tls")]
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tp_capability::{CapabilityDecision, ToolCall};
use tp_provenance::TrustLevel;
use tp_tokenizer::Tokenizer;

use crate::{Gateway, GatewayError, GatewayRequest};

pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1_048_576;
const MAX_POLICY_WORKERS: usize = 8;

struct HttpState<T: Tokenizer> {
    gateway: Arc<Gateway<T>>,
    policy_slots: Arc<Semaphore>,
}

#[derive(Debug, Clone, Copy)]
pub struct HttpConfig {
    pub max_request_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        }
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

pub fn router<T: Tokenizer + 'static>(gateway: Arc<Gateway<T>>) -> Router {
    router_with_config(gateway, HttpConfig::default())
}

pub fn router_with_config<T: Tokenizer + 'static>(
    gateway: Arc<Gateway<T>>,
    config: HttpConfig,
) -> Router {
    let worker_count = std::thread::available_parallelism()
        .map_or(1, |parallelism| parallelism.get().min(MAX_POLICY_WORKERS));
    let state = Arc::new(HttpState {
        gateway,
        policy_slots: Arc::new(Semaphore::new(worker_count)),
    });
    Router::new()
        .route("/health", get(health))
        .route("/v1/evaluate", post(evaluate::<T>))
        .route("/v1/tools/authorize", post(authorize_tool::<T>))
        .route("/v1/metrics", get(metrics::<T>))
        .with_state(state)
        .layer(DefaultBodyLimit::max(config.max_request_bytes))
}

/// Serves plaintext HTTP. Use only behind an authenticated, trusted ingress.
pub async fn serve<T: Tokenizer + 'static>(
    gateway: Arc<Gateway<T>>,
    listen_addr: &str,
) -> Result<(), std::io::Error> {
    serve_with_config(gateway, listen_addr, HttpConfig::default()).await
}

/// Serves plaintext HTTP. Use only behind an authenticated, trusted ingress.
pub async fn serve_with_config<T: Tokenizer + 'static>(
    gateway: Arc<Gateway<T>>,
    listen_addr: &str,
    config: HttpConfig,
) -> Result<(), std::io::Error> {
    if config.max_request_bytes == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "maximum request body size must be greater than zero",
        ));
    }
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    axum::serve(listener, router_with_config(gateway, config)).await
}

/// Serves TLS 1.3 using only the X25519MLKEM768 hybrid key exchange.
///
/// Clients that do not support this group cannot connect. The server
/// certificate still uses a classical signature algorithm.
#[cfg(feature = "pq-tls")]
pub async fn serve_pq_tls<T: Tokenizer + 'static>(
    gateway: Arc<Gateway<T>>,
    listen_addr: &str,
    config: HttpConfig,
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<(), std::io::Error> {
    if config.max_request_bytes == 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "maximum request body size must be greater than zero",
        ));
    }

    let tls_config = axum_server::tls_rustls::RustlsConfig::from_config(pq_tls_server_config(
        certificate_path,
        private_key_path,
    )?);
    let listener = std::net::TcpListener::bind(listen_addr)?;
    axum_server::from_tcp_rustls(listener, tls_config)?
        .serve(router_with_config(gateway, config).into_make_service())
        .await
}

#[cfg(feature = "pq-tls")]
fn pq_tls_server_config(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, std::io::Error> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    let pem_error = |error| match error {
        rustls::pki_types::pem::Error::Io(error) => error,
        error => Error::new(ErrorKind::InvalidData, error),
    };
    let certificates = CertificateDer::pem_file_iter(certificate_path)
        .map_err(pem_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem_error)?;
    if certificates.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "TLS certificate file contains no certificates",
        ));
    }
    let private_key = PrivateKeyDer::from_pem_file(private_key_path).map_err(pem_error)?;

    build_pq_tls_server_config(certificates, private_key)
}

#[cfg(feature = "pq-tls")]
fn build_pq_tls_server_config(
    certificates: Vec<rustls::pki_types::CertificateDer<'static>>,
    private_key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, std::io::Error> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];

    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(Arc::new(config))
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

#[cfg(all(test, feature = "pq-tls"))]
mod pq_tls_tests {
    use std::sync::Arc;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn test_identity() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        (
            identity.cert.der().clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(identity.key_pair.serialize_der().into()),
        )
    }

    fn client_config(
        certificate: rustls::pki_types::CertificateDer<'static>,
        key_exchange_group: &'static dyn rustls::crypto::SupportedKxGroup,
    ) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![key_exchange_group];
        provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    async fn handshake(
        client_config: Arc<rustls::ClientConfig>,
        server_config: Arc<rustls::ServerConfig>,
    ) -> (std::io::Result<rustls::NamedGroup>, std::io::Result<()>) {
        let connector = TlsConnector::from(client_config);
        let acceptor = TlsAcceptor::from(server_config);
        let (client_io, server_io) = tokio::io::duplex(16_384);
        let client_handshake = connector.connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            client_io,
        );
        let server_handshake = acceptor.accept(server_io);
        let (client, server) = tokio::join!(client_handshake, server_handshake);

        let client = client.map(|stream| {
            stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("successful TLS handshake has a negotiated key exchange")
                .name()
        });
        (client, server.map(|_| ()))
    }

    #[test]
    fn provider_has_no_classical_key_exchange_or_aes128_fallback() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];

        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }

    #[tokio::test]
    async fn tls_handshake_requires_hybrid_key_exchange() {
        let (certificate, private_key) = test_identity();
        let server_config =
            super::build_pq_tls_server_config(vec![certificate.clone()], private_key).unwrap();

        let hybrid_client = client_config(
            certificate.clone(),
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        );
        let (client, server) = handshake(hybrid_client, server_config.clone()).await;
        assert_eq!(client.unwrap(), rustls::NamedGroup::X25519MLKEM768);
        server.unwrap();

        let classical_client =
            client_config(certificate, rustls::crypto::aws_lc_rs::kx_group::X25519);
        let (client, server) = handshake(classical_client, server_config).await;
        assert!(client.is_err() || server.is_err());
    }
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(ErrorBody {
            error: message.into(),
        }),
    )
        .into_response()
}

async fn run_policy(
    slots: &Arc<Semaphore>,
    operation: impl FnOnce() -> Response + Send + 'static,
) -> Response {
    let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "gateway is busy");
    };

    // A disconnected client drops its handler, but its blocking work can
    // continue. Keep the permit in the worker until that work has finished.
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    {
        Ok(response) => response,
        Err(error) => {
            eprintln!("gateway worker failed: {error}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "gateway worker failed")
        }
    }
}

async fn evaluate<T: Tokenizer + 'static>(
    State(state): State<Arc<HttpState<T>>>,
    Json(req): Json<GatewayRequest>,
) -> Response {
    let gateway = Arc::clone(&state.gateway);
    run_policy(&state.policy_slots, move || {
        match gateway.handle_prompt(&req) {
            Ok(resp) => {
                let status = if resp.allowed {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                };
                (status, Json(resp)).into_response()
            }
            Err(GatewayError::InvalidRequestId) => {
                error_response(StatusCode::BAD_REQUEST, "invalid request_id")
            }
            Err(error) => {
                eprintln!("gateway evaluation failed: {error}");
                error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "gateway evaluation failed",
                )
            }
        }
    })
    .await
}

async fn authorize_tool<T: Tokenizer + 'static>(
    State(state): State<Arc<HttpState<T>>>,
    Json(call): Json<ToolCall>,
) -> Response {
    let gateway = Arc::clone(&state.gateway);
    run_policy(&state.policy_slots, move || {
        let decision = gateway.authorize_tool(&call, TrustLevel::User);
        let status = match decision {
            CapabilityDecision::Allow => StatusCode::OK,
            CapabilityDecision::Deny { .. } => StatusCode::FORBIDDEN,
        };
        (status, Json(decision)).into_response()
    })
    .await
}

async fn metrics<T: Tokenizer + 'static>(
    State(state): State<Arc<HttpState<T>>>,
) -> impl IntoResponse {
    Json(state.gateway.telemetry().snapshot())
}

#[cfg(test)]
mod worker_tests {
    use super::*;
    use std::sync::mpsc;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn cancelled_requests_keep_their_worker_slot_until_work_finishes() {
        let slots = Arc::new(Semaphore::new(1));
        let worker_slots = Arc::clone(&slots);
        let (started, worker_started) = oneshot::channel();
        let (release_worker, released) = mpsc::channel();
        let request = tokio::spawn(async move {
            run_policy(&worker_slots, move || {
                started.send(()).unwrap();
                let _ = released.recv();
                StatusCode::OK.into_response()
            })
            .await
        });

        worker_started.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());

        let overloaded = run_policy(&slots, || StatusCode::OK.into_response()).await;
        assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);

        release_worker.send(()).unwrap();
        drop(slots.acquire().await.unwrap());
        let recovered = run_policy(&slots, || StatusCode::OK.into_response()).await;
        assert_eq!(recovered.status(), StatusCode::OK);
    }
}
