use serde::{Deserialize, Serialize};

/// Tamaño máximo de frame WebSocket permitido (64 KiB).
pub const MAX_WS_FRAME_SIZE: usize = 65_536;

/// Tamaño fijo de cada paquete Onion en la red (1024 bytes).
pub const ONION_PACKET_SIZE: usize = 1024;

/// TTL por defecto en Redis RAM para mensajes offline (24 horas).
pub const REDIS_INBOX_TTL_SECS: i64 = 86_400;

/// Máximo de mensajes encolados en RAM por cada `peer_id` para evitar agotamiento de memoria.
pub const MAX_INBOX_MESSAGES: isize = 500;

/// Valida que un `peer_id` tenga exactamente 64 caracteres hexadecimales (hash BLAKE3).
pub fn is_valid_peer_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Tipos de señalización ICE/STUN para establecimiento P2P.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Offer,
    Answer,
    Candidate,
    PunchSync,
}

/// Sobres opacos soportados por el relé.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Envelope {
    /// Señalización P2P en tiempo real (WebRTC/ICE/STUN). No se encola offline.
    P2pSignal {
        target_peer_id: String,
        #[serde(default)]
        from_peer_id: Option<String>,
        signal_kind: SignalKind,
        payload: serde_json::Value,
    },

    /// Paquete Onion de tamaño fijo (1024 bytes codificados en Base64 o enviados como frame binario).
    OnionHop { packet_b64: String },

    /// Mensaje cifrado extremo a extremo (entrega directa o cola RAM en Redis).
    CipherMessage {
        target_peer_id: String,
        #[serde(default)]
        sender_peer_id: Option<String>,
        msg_id: String,
        ciphertext_b64: String,
        nonce_b64: String,
        #[serde(default)]
        ephemeral_pub_hex: Option<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
    },

    /// Confirmación efímera de entrega.
    Ack {
        target_peer_id: String,
        #[serde(default)]
        from_peer_id: Option<String>,
        msg_id: String,
    },

    /// Confirmación efímera de destrucción de mensaje volátil en RAM.
    BurnAck {
        target_peer_id: String,
        #[serde(default)]
        from_peer_id: Option<String>,
        msg_id: String,
    },

    /// Paquete firmado de borrado remoto (Kill Switch) con máxima prioridad.
    WipeSignal {
        target_peer_id: String,
        #[serde(default)]
        from_peer_id: Option<String>,
        sender_ed25519_pub_hex: String,
        signature_hex: String,
        timestamp: u64,
        payload_b64: String,
    },
}

/// Directiva interna descifrada de una capa `OnionPacket`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "directive", rename_all = "snake_case")]
pub enum OnionDirective {
    /// Entrega el `CipherMessage` interno al peer destino (o lo encola en Redis si está offline).
    DeliverToPeer {
        target_peer_id: String,
        message: Box<Envelope>,
    },

    /// Reenvía la capa interna al siguiente nodo relé, rellenando nuevamente a 1024 bytes.
    ForwardToRelay {
        next_ws_url: String,
        /// Prefijo binario del siguiente paquete (`32B ephem || 12B nonce || 2B ct_len || ct`)
        /// codificado en Base64.
        next_packet_b64: String,
    },
}

/// Paquete binario Onion de tamaño constante (1024 bytes):
/// `[0..32]`   Clave pública efímera X25519 del remitente para este salto
/// `[32..44]`  Nonce ChaCha20-Poly1305 (12 bytes)
/// `[44..46]`  Longitud del ciphertext `ct_len` en big-endian (`u16`)
/// `[46..46+ct_len]` Ciphertext AEAD (incluye tag Poly1305 de 16 bytes)
/// `[46+ct_len..1024]` Padding con entropía aleatoria
#[derive(Debug, Clone)]
pub struct OnionPacket {
    pub bytes: [u8; ONION_PACKET_SIZE],
}

impl OnionPacket {
    pub const HEADER_LEN: usize = 32 + 12 + 2; // 46 bytes
    pub const MAX_CIPHERTEXT_LEN: usize = ONION_PACKET_SIZE - Self::HEADER_LEN; // 978 bytes

    pub fn from_slice(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != ONION_PACKET_SIZE {
            return Err("onion packet must be exactly 1024 bytes");
        }
        let mut bytes = [0u8; ONION_PACKET_SIZE];
        bytes.copy_from_slice(data);
        Ok(Self { bytes })
    }

    pub fn ephemeral_pub(&self) -> &[u8; 32] {
        self.bytes[0..32]
            .try_into()
            .expect("slice length is 32 bytes")
    }

    pub fn nonce(&self) -> &[u8; 12] {
        self.bytes[32..44]
            .try_into()
            .expect("slice length is 12 bytes")
    }

    pub fn ciphertext(&self) -> Result<&[u8], &'static str> {
        let ct_len = u16::from_be_bytes([self.bytes[44], self.bytes[45]]) as usize;
        if ct_len < 16 || ct_len > Self::MAX_CIPHERTEXT_LEN {
            return Err("invalid onion ciphertext length");
        }
        Ok(&self.bytes[Self::HEADER_LEN..Self::HEADER_LEN + ct_len])
    }
}
