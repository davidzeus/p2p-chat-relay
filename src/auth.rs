use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

/// Identidad criptográfica del nodo relé.
/// Mantiene las claves privadas únicamente en memoria RAM (sin persistencia en disco).
#[derive(Clone)]
pub struct NodeIdentity {
    pub node_name: String,
    pub ws_url: String,
    pub node_id: String,
    signing_key: SigningKey,
    pub ed25519_pub_hex: String,
    x25519_secret: X25519StaticSecret,
    pub x25519_pub_hex: String,
}

/// Descriptor público firmado del nodo expuesto en `GET /node-info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub node_name: String,
    pub ws_url: String,
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub signature_hex: String,
}

/// Desafío enviado por el servidor inmediatamente al abrir `/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallenge {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub nonce_hex: String,
}

/// Respuesta esperada del cliente en menos de 5 segundos.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub ed25519_pub_hex: String,
    pub x25519_pub_hex: String,
    pub signature_hex: String,
}

/// Confirmación enviada al cliente tras verificar la firma Ed25519.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthOk {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub peer_id: String,
}

impl NodeIdentity {
    /// Carga las semillas desde variables de entorno o genera claves efímeras en RAM si están vacías.
    pub fn from_env_or_ephemeral(
        node_name: String,
        ws_url: String,
        ed25519_seed_hex: Option<String>,
        x25519_seed_hex: Option<String>,
    ) -> Result<Self, String> {
        let ed_seed = load_or_generate_seed(ed25519_seed_hex.as_deref(), "NODE_ED25519_SEED_HEX")?;
        let x_seed = load_or_generate_seed(x25519_seed_hex.as_deref(), "NODE_X25519_SEED_HEX")?;

        let signing_key = SigningKey::from_bytes(&ed_seed);
        let ed_pub = signing_key.verifying_key();
        let ed25519_pub_hex = hex::encode(ed_pub.as_bytes());

        let x25519_secret = X25519StaticSecret::from(*x_seed);
        let x_pub = X25519PublicKey::from(&x25519_secret);
        let x25519_pub_hex = hex::encode(x_pub.as_bytes());

        let node_id = derive_id(ed_pub.as_bytes(), x_pub.as_bytes());

        Ok(Self {
            node_name,
            ws_url,
            node_id,
            signing_key,
            ed25519_pub_hex,
            x25519_secret,
            x25519_pub_hex,
        })
    }

    /// Devuelve referencia a la clave privada X25519 para descifrado de saltos Onion.
    pub fn x25519_secret(&self) -> &X25519StaticSecret {
        &self.x25519_secret
    }

    /// Firma un nonce de desafío WebSocket para autenticar conexiones salientes entre nodos relé.
    pub fn sign_challenge(&self, nonce: &[u8]) -> AuthResponse {
        let signature = self.signing_key.sign(nonce);
        AuthResponse {
            msg_type: "auth_response".to_string(),
            ed25519_pub_hex: self.ed25519_pub_hex.clone(),
            x25519_pub_hex: self.x25519_pub_hex.clone(),
            signature_hex: hex::encode(signature.to_bytes()),
        }
    }

    /// Genera y firma el descriptor público del nodo.
    pub fn signed_node_info(&self) -> NodeInfo {
        let canonical = format!(
            "p2p-chat-relay:node-info:v1:{}:{}:{}:{}",
            self.node_id, self.ws_url, self.ed25519_pub_hex, self.x25519_pub_hex
        );
        let signature = self.signing_key.sign(canonical.as_bytes());
        NodeInfo {
            node_id: self.node_id.clone(),
            node_name: self.node_name.clone(),
            ws_url: self.ws_url.clone(),
            ed25519_pub_hex: self.ed25519_pub_hex.clone(),
            x25519_pub_hex: self.x25519_pub_hex.clone(),
            signature_hex: hex::encode(signature.to_bytes()),
        }
    }
}

/// Genera un nonce criptográfico aleatorio de 32 bytes para el desafío WebSocket.
pub fn generate_challenge_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Verifica la respuesta Ed25519 del cliente sobre el nonce y deriva `peer_id`.
/// `peer_id = blake3(ed25519_pub_bytes || x25519_pub_bytes)`
pub fn verify_auth_response(
    resp: &AuthResponse,
    expected_nonce: &[u8; 32],
) -> Result<String, &'static str> {
    if resp.msg_type != "auth_response" {
        return Err("invalid auth message type");
    }

    let ed_pub_bytes: [u8; 32] = hex::decode(&resp.ed25519_pub_hex)
        .map_err(|_| "invalid ed25519_pub_hex")?
        .try_into()
        .map_err(|_| "ed25519_pub_hex must be 32 bytes")?;

    let x_pub_bytes: [u8; 32] = hex::decode(&resp.x25519_pub_hex)
        .map_err(|_| "invalid x25519_pub_hex")?
        .try_into()
        .map_err(|_| "x25519_pub_hex must be 32 bytes")?;

    let sig_bytes: [u8; 64] = hex::decode(&resp.signature_hex)
        .map_err(|_| "invalid signature_hex")?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes")?;

    let verifying_key =
        VerifyingKey::from_bytes(&ed_pub_bytes).map_err(|_| "invalid ed25519 public key")?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify_strict(expected_nonce, &signature)
        .map_err(|_| "ed25519 signature verification failed")?;

    Ok(derive_id(&ed_pub_bytes, &x_pub_bytes))
}

/// Deriva un identificador único de 64 caracteres hex con BLAKE3.
pub fn derive_id(ed25519_pub: &[u8; 32], x25519_pub: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ed25519_pub);
    hasher.update(x25519_pub);
    hasher.finalize().to_hex().to_string()
}

fn load_or_generate_seed(
    seed_hex: Option<&str>,
    var_name: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    match seed_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str)
                .map_err(|e| format!("{var_name} tiene formato hex inválido: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("{var_name} debe tener exactamente 32 bytes (64 hex chars)"))?;
            Ok(Zeroizing::new(arr))
        }
        None => {
            tracing::warn!("{var_name} no definida; generando clave efímera en RAM");
            let mut arr = [0u8; 32];
            OsRng.fill_bytes(&mut arr);
            Ok(Zeroizing::new(arr))
        }
    }
}
