mod auth;
mod onion_hop;
mod protocol;
mod relay;

use std::env;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State, WebSocketUpgrade};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use axum::Router;
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use crate::auth::NodeIdentity;
use crate::protocol::MAX_WS_FRAME_SIZE;
use crate::relay::{handle_ws_connection, RelayState};

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    node_name: String,
    online_peers: usize,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .without_time()
        .init();

    let node_name = env::var("NODE_NAME").unwrap_or_else(|_| "home-relay-01".to_string());
    let ws_url = env::var("NODE_WS_URL").unwrap_or_else(|_| "ws://localhost:8080/ws".to_string());
    let bind_addr = env::var("RELAY_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());

    let ed25519_seed_hex = env::var("NODE_ED25519_SEED_HEX").ok();
    let x25519_seed_hex = env::var("NODE_X25519_SEED_HEX").ok();

    let identity = Arc::new(
        NodeIdentity::from_env_or_ephemeral(
            node_name.clone(),
            ws_url,
            ed25519_seed_hex,
            x25519_seed_hex,
        )
        .expect("failed to initialize node cryptographic identity"),
    );

    let redis_client = redis::Client::open(redis_url).expect("invalid REDIS_URL");
    let redis_conn = redis::aio::ConnectionManager::new(redis_client)
        .await
        .expect("failed to connect to Redis RAM queue");

    let state = RelayState::new(Arc::clone(&identity), redis_conn);

    tracing::info!(
        node_name = %identity.node_name,
        node_id = %identity.node_id,
        bind_addr = %bind_addr,
        "p2p-chat-relay iniciado (zero-knowledge, sin persistencia en disco)"
    );

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/node-info", get(node_info_handler))
        .route("/ws", get(ws_handler))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

async fn health_handler(State(state): State<Arc<RelayState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        node_name: state.identity.node_name.clone(),
        online_peers: state.online_peers_count(),
    })
}

async fn node_info_handler(State(state): State<Arc<RelayState>>) -> impl IntoResponse {
    Json(state.identity.signed_node_info())
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> Response {
    let Ok(auth_permit) = state.auth_semaphore.clone().try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay busy").into_response();
    };

    ws.max_message_size(MAX_WS_FRAME_SIZE)
        .max_frame_size(MAX_WS_FRAME_SIZE)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, auth_permit))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    res
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("apagando nodo relé limpiamente");
}
