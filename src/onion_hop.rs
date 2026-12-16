use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use x25519_dalek::PublicKey as X25519PublicKey;
use zeroize::Zeroizing;

use crate::auth::{AuthChallenge, NodeIdentity};
use crate::protocol::{OnionDirective, OnionPacket, ONION_PACKET_SIZE};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

const POOL_CHANNEL_CAPACITY: usize = 256;
const MAX_RELAY_POOL_CONNS: usize = 128;

/// Descifra una capa del paquete Onion usando la clave privada X25519 del nodo
/// y ChaCha20-Poly1305 con clave derivada mediante BLAKE3.
pub fn decrypt_onion_layer(
    identity: &NodeIdentity,
    packet: &OnionPacket,
) -> Result<OnionDirective, String> {
    let ephem_pub = X25519PublicKey::from(*packet.ephemeral_pub());
    let shared_secret = identity.x25519_secret().diffie_hellman(&ephem_pub);

    let key_bytes = Zeroizing::new(blake3::derive_key(
        "p2p-chat-relay:onion-layer:v1",
        shared_secret.as_bytes(),
    ));

    let cipher = ChaCha20Poly1305::new(key_bytes.as_ref().into());
    let ciphertext = packet.ciphertext().map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(packet.nonce());

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "onion layer AEAD decryption failed".to_string())?;

    serde_json::from_slice::<OnionDirective>(&plaintext)
        .map_err(|e| format!("invalid onion directive: {e}"))
}

/// Reconstruye un paquete Onion de exactamente `1024` bytes rellenando el resto con entropía aleatoria.
pub fn build_padded_next_packet(next_packet_b64: &str) -> Result<[u8; ONION_PACKET_SIZE], String> {
    let prefix = B64
        .decode(next_packet_b64.trim())
        .map_err(|e| format!("invalid base64 next_packet: {e}"))?;

    if prefix.len() < OnionPacket::HEADER_LEN + 16 || prefix.len() > ONION_PACKET_SIZE {
        return Err("next_packet length out of valid bounds".to_string());
    }

    let mut padded = [0u8; ONION_PACKET_SIZE];
    padded[..prefix.len()].copy_from_slice(&prefix);
    if prefix.len() < ONION_PACKET_SIZE {
        OsRng.fill_bytes(&mut padded[prefix.len()..]);
    }
    Ok(padded)
}

/// Pool de conexiones WebSocket salientes hacia otros nodos relé para reenvío Onion.
pub struct RelayPool {
    identity: Arc<NodeIdentity>,
    conns: DashMap<String, mpsc::Sender<[u8; ONION_PACKET_SIZE]>>,
}

impl RelayPool {
    pub fn new(identity: Arc<NodeIdentity>) -> Self {
        Self {
            identity,
            conns: DashMap::new(),
        }
    }

    /// Reenvía un paquete Onion de 1024 bytes hacia `next_ws_url` reutilizando la conexión del pool.
    /// Incluye protección SSRF contra redes privadas/internas y límite de conexiones salientes.
    pub async fn forward_packet(
        &self,
        next_ws_url: &str,
        packet: [u8; ONION_PACKET_SIZE],
    ) -> Result<(), String> {
        validate_outbound_relay_url(next_ws_url).await?;

        if !self.conns.contains_key(next_ws_url) && self.conns.len() >= MAX_RELAY_POOL_CONNS {
            return Err("relay pool outbound connection limit reached".to_string());
        }

        let sender = self.get_or_spawn_sender(next_ws_url);
        if sender.send(packet).await.is_ok() {
            return Ok(());
        }

        // Si el canal cerró (desconexión previa), recreamos el worker una vez.
        self.conns.remove(next_ws_url);
        let retry_sender = self.get_or_spawn_sender(next_ws_url);
        retry_sender
            .send(packet)
            .await
            .map_err(|_| "failed to enqueue packet to relay worker".to_string())
    }

    fn get_or_spawn_sender(&self, ws_url: &str) -> mpsc::Sender<[u8; ONION_PACKET_SIZE]> {
        if let Some(existing) = self.conns.get(ws_url) {
            if !existing.is_closed() {
                return existing.clone();
            }
        }

        let (tx, rx) = mpsc::channel(POOL_CHANNEL_CAPACITY);
        self.conns.insert(ws_url.to_string(), tx.clone());

        let url = ws_url.to_string();
        let identity = Arc::clone(&self.identity);
        tokio::spawn(async move {
            run_relay_worker(url, identity, rx).await;
        });

        tx
    }
}

async fn validate_outbound_relay_url(raw_url: &str) -> Result<(), String> {
    if raw_url.len() > 256 {
        return Err("next_ws_url too long".to_string());
    }

    let allow_insecure = std::env::var("ALLOW_INSECURE_WS_FORWARD")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let (default_port, rest) = if let Some(r) = raw_url.strip_prefix("wss://") {
        (443u16, r)
    } else if allow_insecure {
        if let Some(r) = raw_url.strip_prefix("ws://") {
            (80u16, r)
        } else {
            return Err("next_ws_url must use wss://".to_string());
        }
    } else {
        return Err("next_ws_url must use wss://".to_string());
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid next_ws_url authority".to_string());
    }

    let (host, port) = if authority.starts_with('[') {
        // IPv6 literal [addr]:port
        let end_bracket = authority
            .find(']')
            .ok_or_else(|| "invalid ipv6 host".to_string())?;
        let h = &authority[1..end_bracket];
        let after = &authority[end_bracket + 1..];
        let p = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| "invalid port".to_string())?
        } else if after.is_empty() {
            default_port
        } else {
            return Err("invalid host/port".to_string());
        };
        (h, p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p = port_str
            .parse::<u16>()
            .map_err(|_| "invalid port".to_string())?;
        (h, p)
    } else {
        (authority, default_port)
    };

    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || matches!(
            host_lower.as_str(),
            "redis" | "relay" | "cloudflared" | "coturn"
        )
    {
        return Err("forbidden internal relay host".to_string());
    }

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "dns resolution failed for next_ws_url".to_string())?;

    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_forbidden_ip(addr.ip()) {
            return Err("ssrf protection: forbidden target ip range".to_string());
        }
    }

    if !resolved_any {
        return Err("no addresses resolved for next_ws_url".to_string());
    }
    Ok(())
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        // 0.0.0.0/8 ("this network")
        || octets[0] == 0
        // 100.64.0.0/10 (CGNAT)
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        // fc00::/7 (Unique Local Address)
        || (segs[0] & 0xfe00) == 0xfc00
        // fe80::/10 (Link-local)
        || (segs[0] & 0xffc0) == 0xfe80
}

async fn run_relay_worker(
    ws_url: String,
    identity: Arc<NodeIdentity>,
    mut rx: mpsc::Receiver<[u8; ONION_PACKET_SIZE]>,
) {
    while let Some(first_packet) = rx.recv().await {
        if let Err(err) = connect_and_forward(&ws_url, &identity, first_packet, &mut rx).await {
            tracing::warn!(target_relay = %ws_url, error = %err, "onion relay forwarder disconnected");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

async fn connect_and_forward(
    ws_url: &str,
    identity: &NodeIdentity,
    first_packet: [u8; ONION_PACKET_SIZE],
    rx: &mut mpsc::Receiver<[u8; ONION_PACKET_SIZE]>,
) -> Result<(), String> {
    let (ws_stream, _) = tokio::time::timeout(Duration::from_secs(10), connect_async(ws_url))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("ws connect error: {e}"))?;

    let (mut write, mut read) = ws_stream.split();

    // Completar handshake Ed25519 obligatorio del relé destino
    let challenge_msg = tokio::time::timeout(Duration::from_secs(5), read.next())
        .await
        .map_err(|_| "auth challenge timeout".to_string())?
        .ok_or_else(|| "connection closed before auth challenge".to_string())?
        .map_err(|e| format!("ws read error: {e}"))?;

    let challenge_text = match challenge_msg {
        WsMessage::Text(txt) => txt.to_string(),
        _ => return Err("expected text auth_challenge".to_string()),
    };

    let challenge: AuthChallenge = serde_json::from_str(&challenge_text)
        .map_err(|e| format!("invalid auth_challenge json: {e}"))?;
    if challenge.msg_type != "auth_challenge" {
        return Err("unexpected handshake message".to_string());
    }

    let nonce_bytes = hex::decode(&challenge.nonce_hex)
        .map_err(|_| "invalid challenge nonce_hex".to_string())?;
    let auth_resp = identity.sign_challenge(&nonce_bytes);
    let auth_json = serde_json::to_string(&auth_resp).map_err(|e| e.to_string())?;

    write
        .send(WsMessage::Text(auth_json.into()))
        .await
        .map_err(|e| format!("failed to send auth_response: {e}"))?;

    // Enviar el primer paquete que activó la conexión
    write
        .send(WsMessage::Binary(first_packet.to_vec().into()))
        .await
        .map_err(|e| format!("failed to send onion packet: {e}"))?;

    let mut keepalive = tokio::time::interval(Duration::from_secs(25));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe_pkt = rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        write
                            .send(WsMessage::Binary(pkt.to_vec().into()))
                            .await
                            .map_err(|e| format!("failed to forward onion packet: {e}"))?;
                    }
                    None => break,
                }
            }
            _ = keepalive.tick() => {
                if write.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            incoming = read.next() => {
                match incoming {
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(WsMessage::Ping(p))) => {
                        let _ = write.send(WsMessage::Pong(p)).await;
                    }
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    Ok(())
}
