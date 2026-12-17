use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, Semaphore};

use crate::auth::{
    generate_challenge_nonce, verify_auth_response, AuthChallenge, AuthOk, AuthResponse,
    NodeIdentity,
};
use crate::onion_hop::{build_padded_next_packet, decrypt_onion_layer, RelayPool};
use crate::protocol::{
    is_valid_peer_id, Envelope, OnionDirective, OnionPacket, MAX_INBOX_MESSAGES,
    MAX_WS_FRAME_SIZE, REDIS_INBOX_TTL_SECS,
};

const AUTH_TIMEOUT_SECS: u64 = 5;
const KEEPALIVE_INTERVAL_SECS: u64 = 25;
const PEER_CHANNEL_CAPACITY: usize = 128;
const MAX_CONCURRENT_PEERS: usize = 4096;
const MAX_PENDING_AUTH: usize = 256;

/// Rate-limiter simple por conexión (ventana deslizante de 1 segundo).
const RATE_LIMIT_MAX_MSGS_PER_SEC: u32 = 60;

/// Conexión saliente de un peer autenticado con canal de alta prioridad para `WipeSignal`.
#[derive(Clone)]
pub struct PeerHandle {
    pub conn_id: u64,
    pub high_prio_tx: mpsc::Sender<String>,
    pub normal_tx: mpsc::Sender<String>,
}

/// Estado compartido del servidor relé (100% en RAM).
pub struct RelayState {
    pub identity: Arc<NodeIdentity>,
    pub peers: DashMap<String, Vec<PeerHandle>>,
    pub redis: redis::aio::ConnectionManager,
    pub onion_pool: Arc<RelayPool>,
    pub auth_semaphore: Arc<Semaphore>,
    pub peer_semaphore: Arc<Semaphore>,
    next_conn_id: AtomicU64,
}

impl RelayState {
    pub fn new(
        identity: Arc<NodeIdentity>,
        redis: redis::aio::ConnectionManager,
    ) -> Arc<Self> {
        let onion_pool = Arc::new(RelayPool::new(Arc::clone(&identity)));
        Arc::new(Self {
            identity,
            peers: DashMap::new(),
            redis,
            onion_pool,
            auth_semaphore: Arc::new(Semaphore::new(MAX_PENDING_AUTH)),
            peer_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PEERS)),
            next_conn_id: AtomicU64::new(1),
        })
    }

    pub fn online_peers_count(&self) -> usize {
        self.peers.len()
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }
}

struct RateLimiter {
    window_start: Instant,
    count: u32,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 1;
            return true;
        }
        self.count += 1;
        self.count <= RATE_LIMIT_MAX_MSGS_PER_SEC
    }
}

/// Maneja el ciclo completo de una conexión WebSocket entrante en `/ws`.
pub async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<RelayState>,
    auth_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    // 1. Enviar desafío Ed25519 obligatorio
    let nonce = generate_challenge_nonce();
    let challenge = AuthChallenge {
        msg_type: "auth_challenge".to_string(),
        nonce_hex: hex::encode(nonce),
    };
    let challenge_json = match serde_json::to_string(&challenge) {
        Ok(j) => j,
        Err(_) => return,
    };

    if ws_tx.send(Message::Text(challenge_json.into())).await.is_err() {
        return;
    }

    // 2. Esperar respuesta del cliente en <= 5 segundos
    let auth_frame = tokio::time::timeout(Duration::from_secs(AUTH_TIMEOUT_SECS), ws_rx.next()).await;
    let resp_text = match auth_frame {
        Ok(Some(Ok(Message::Text(txt)))) => txt.to_string(),
        _ => {
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    let auth_resp: AuthResponse = match serde_json::from_str(&resp_text) {
        Ok(r) => r,
        Err(_) => {
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    let peer_id = match verify_auth_response(&auth_resp, &nonce) {
        Ok(id) => id,
        Err(_) => {
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    // Liberar slot de autenticación pendiente y adquirir slot de peer conectado
    drop(auth_permit);
    let Ok(_peer_permit) = state.peer_semaphore.clone().try_acquire_owned() else {
        let _ = ws_tx.send(Message::Close(None)).await;
        return;
    };

    // Confirmar autenticación exitosa
    let auth_ok = AuthOk {
        msg_type: "auth_ok".to_string(),
        peer_id: peer_id.clone(),
    };
    if let Ok(ok_json) = serde_json::to_string(&auth_ok) {
        if ws_tx.send(Message::Text(ok_json.into())).await.is_err() {
            return;
        }
    }

    // 3. Registrar peer en memoria (DashMap) sin expulsar otras conexiones activas del mismo peer
    let conn_id = state.alloc_conn_id();
    let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<String>(PEER_CHANNEL_CAPACITY);
    let (normal_tx, mut normal_rx) = mpsc::channel::<String>(PEER_CHANNEL_CAPACITY);

    state.peers.entry(peer_id.clone()).or_default().push(PeerHandle {
        conn_id,
        high_prio_tx,
        normal_tx: normal_tx.clone(),
    });

    // 4. Drenar cola offline en Redis RAM de forma atómica (LRANGE + DEL)
    drain_offline_inbox(&state, &peer_id, &normal_tx).await;

    // 5. Task escritor con prioridad estricta (WipeSignal > mensajes normales) y Ping cada 25s
    let writer_task = tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(Duration::from_secs(KEEPALIVE_INTERVAL_SECS));
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;

                Some(urgent_json) = high_prio_rx.recv() => {
                    if ws_tx.send(Message::Text(urgent_json.into())).await.is_err() {
                        break;
                    }
                }
                Some(normal_json) = normal_rx.recv() => {
                    if ws_tx.send(Message::Text(normal_json.into())).await.is_err() {
                        break;
                    }
                }
                _ = keepalive.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    // 6. Bucle lector con rate-limiting por conexión
    let mut rate_limiter = RateLimiter::new();
    while let Some(msg_res) = ws_rx.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(_) => break,
        };

        match msg {
            Message::Text(txt) => {
                if txt.len() > MAX_WS_FRAME_SIZE || !rate_limiter.allow() {
                    break;
                }
                match serde_json::from_str::<Envelope>(txt.as_str()) {
                    Ok(envelope) => process_envelope(&state, &peer_id, envelope).await,
                    Err(err) => {
                        tracing::warn!(error = %err, "invalid envelope json received");
                    }
                }
            }
            Message::Binary(bin) => {
                if bin.len() > MAX_WS_FRAME_SIZE || !rate_limiter.allow() {
                    break;
                }
                match OnionPacket::from_slice(&bin) {
                    Ok(packet) => handle_onion_packet(&state, &packet).await,
                    Err(err) => {
                        tracing::warn!(len = bin.len(), error = %err, "invalid binary onion packet");
                    }
                }
            }
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
        }
    }

    // 7. Limpieza en memoria al desconectar (solo esta conexión específica)
    if let Some(mut handles) = state.peers.get_mut(&peer_id) {
        handles.retain(|h| h.conn_id != conn_id);
        if handles.is_empty() {
            drop(handles);
            state.peers.remove_if(&peer_id, |_, v| v.is_empty());
        }
    }
    writer_task.abort();
}

async fn process_envelope(state: &Arc<RelayState>, sender_peer_id: &str, envelope: Envelope) {
    match envelope {
        Envelope::P2pSignal {
            target_peer_id,
            signal_kind,
            payload,
            ..
        } => {
            let outbound = Envelope::P2pSignal {
                target_peer_id: target_peer_id.clone(),
                from_peer_id: Some(sender_peer_id.to_string()),
                signal_kind,
                payload,
            };
            deliver_ephemeral(state, &target_peer_id, &outbound, false).await;
        }

        Envelope::OnionHop { packet_b64 } => {
            if let Ok(bytes) = B64.decode(packet_b64.trim()) {
                if let Ok(packet) = OnionPacket::from_slice(&bytes) {
                    handle_onion_packet(state, &packet).await;
                }
            }
        }

        Envelope::CipherMessage {
            target_peer_id,
            msg_id,
            ciphertext_b64,
            nonce_b64,
            ephemeral_pub_hex,
            ttl_secs,
            ..
        } => {
            let outbound = Envelope::CipherMessage {
                target_peer_id: target_peer_id.clone(),
                sender_peer_id: Some(sender_peer_id.to_string()),
                msg_id,
                ciphertext_b64,
                nonce_b64,
                ephemeral_pub_hex,
                ttl_secs,
            };
            deliver_or_queue(state, &target_peer_id, &outbound, ttl_secs).await;
        }

        Envelope::Ack {
            target_peer_id,
            msg_id,
            ..
        } => {
            let outbound = Envelope::Ack {
                target_peer_id: target_peer_id.clone(),
                from_peer_id: Some(sender_peer_id.to_string()),
                msg_id,
            };
            deliver_ephemeral(state, &target_peer_id, &outbound, false).await;
        }

        Envelope::BurnAck {
            target_peer_id,
            msg_id,
            ..
        } => {
            let outbound = Envelope::BurnAck {
                target_peer_id: target_peer_id.clone(),
                from_peer_id: Some(sender_peer_id.to_string()),
                msg_id,
            };
            deliver_ephemeral(state, &target_peer_id, &outbound, false).await;
        }

        Envelope::WipeSignal {
            target_peer_id,
            sender_ed25519_pub_hex,
            signature_hex,
            timestamp,
            payload_b64,
            ..
        } => {
            let outbound = Envelope::WipeSignal {
                target_peer_id: target_peer_id.clone(),
                from_peer_id: Some(sender_peer_id.to_string()),
                sender_ed25519_pub_hex,
                signature_hex,
                timestamp,
                payload_b64,
            };
            // Máxima prioridad: si está online va por canal urgente; si está offline se encola en Redis.
            if !deliver_ephemeral(state, &target_peer_id, &outbound, true).await {
                enqueue_in_redis(state, &target_peer_id, &outbound, Some(REDIS_INBOX_TTL_SECS))
                    .await;
            }
        }
    }
}

async fn handle_onion_packet(state: &Arc<RelayState>, packet: &OnionPacket) {
    let directive = match decrypt_onion_layer(&state.identity, packet) {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!(error = %err, "onion layer decrypt failed");
            return;
        }
    };

    match directive {
        OnionDirective::DeliverToPeer {
            target_peer_id,
            message,
        } => {
            let ttl = match message.as_ref() {
                Envelope::CipherMessage { ttl_secs, .. } => *ttl_secs,
                _ => Some(REDIS_INBOX_TTL_SECS),
            };
            deliver_or_queue(state, &target_peer_id, &message, ttl).await;
        }

        OnionDirective::ForwardToRelay {
            next_ws_url,
            next_packet_b64,
        } => {
            if let Ok(padded_packet) = build_padded_next_packet(&next_packet_b64) {
                if let Err(err) = state
                    .onion_pool
                    .forward_packet(&next_ws_url, padded_packet)
                    .await
                {
                    tracing::warn!(error = %err, "failed to forward onion hop");
                }
            }
        }
    }
}

async fn deliver_ephemeral(
    state: &Arc<RelayState>,
    target_peer_id: &str,
    envelope: &Envelope,
    high_priority: bool,
) -> bool {
    if !is_valid_peer_id(target_peer_id) {
        tracing::warn!("invalid target_peer_id format");
        return false;
    }
    let Some(handles) = state.peers.get(target_peer_id) else {
        return false;
    };

    let Ok(json) = serde_json::to_string(envelope) else {
        return false;
    };

    let mut delivered = false;
    for peer in handles.iter() {
        let tx = if high_priority {
            &peer.high_prio_tx
        } else {
            &peer.normal_tx
        };
        if tx.try_send(json.clone()).is_ok() {
            delivered = true;
        }
    }
    delivered
}

async fn deliver_or_queue(
    state: &Arc<RelayState>,
    target_peer_id: &str,
    envelope: &Envelope,
    ttl_secs: Option<i64>,
) {
    if !deliver_ephemeral(state, target_peer_id, envelope, false).await {
        enqueue_in_redis(state, target_peer_id, envelope, ttl_secs).await;
    }
}

async fn enqueue_in_redis(
    state: &Arc<RelayState>,
    target_peer_id: &str,
    envelope: &Envelope,
    ttl_secs: Option<i64>,
) {
    if !is_valid_peer_id(target_peer_id) {
        return;
    }
    let Ok(serialized) = serde_json::to_string(envelope) else {
        return;
    };

    let ttl = ttl_secs
        .unwrap_or(REDIS_INBOX_TTL_SECS)
        .clamp(1, REDIS_INBOX_TTL_SECS);
    let key = format!("inbox:{target_peer_id}");
    let mut conn = state.redis.clone();

    let res: redis::RedisResult<()> = redis::pipe()
        .atomic()
        .cmd("RPUSH")
        .arg(&key)
        .arg(&serialized)
        .cmd("LTRIM")
        .arg(&key)
        .arg(-MAX_INBOX_MESSAGES)
        .arg(-1)
        .cmd("EXPIRE")
        .arg(&key)
        .arg(ttl)
        .query_async(&mut conn)
        .await;

    if let Err(err) = res {
        tracing::warn!(error = %err, "redis enqueue failed");
    }
}

async fn drain_offline_inbox(
    state: &Arc<RelayState>,
    peer_id: &str,
    normal_tx: &mpsc::Sender<String>,
) {
    let key = format!("inbox:{peer_id}");
    let mut conn = state.redis.clone();

    let res: redis::RedisResult<(Vec<String>, i64)> = redis::pipe()
        .atomic()
        .cmd("LRANGE")
        .arg(&key)
        .arg(0)
        .arg(-1)
        .cmd("DEL")
        .arg(&key)
        .query_async(&mut conn)
        .await;

    if let Ok((items, _deleted)) = res {
        for item in items {
            if normal_tx.send(item).await.is_err() {
                break;
            }
        }
    }
}
