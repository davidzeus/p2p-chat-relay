# p2p-chat-relay

**Relé P2P Zero-Knowledge con Enrutamiento Cebolla (Onion Routing) de tamaño constante, autenticación Ed25519 y cero persistencia en disco.**

> **Llamado a especialistas en seguridad, privacidad y operadores de infraestructura:**  
> Un relé aislado solo oculta el contenido; una **red federada de nodos independientes** oculta además el grafo de comunicaciones y la dirección IP de origen y destino. **Levantar tu propio nodo privado** —incluso desde una PC doméstica o un VPS modesto sin abrir puertos— suma un nuevo salto criptográfico a la red, diversifica jurisdicciones/ASNs y dificulta el análisis de tráfico por correlación temporal o de entrada/salida. **Cuantos más nodos seamos, más saltos y mayor anonimato tendrá cada usuario.**

---

## Modelo de Amenazas y Garantías Arquitectónicas

`p2p-chat-relay` está diseñado bajo la premisa de que **el servidor relé es potencialmente observable o confiscable** en cualquier momento:

1. **Cero persistencia en disco (RAM-Only by Design):**
   - El binario en Rust no escribe archivos, bases de datos ni logs de IPs o `peer_id`s.
   - La cola offline (`inbox:<peer_id>`) vive exclusivamente en **Redis en memoria RAM** (`--save "" --appendonly no --maxmemory-policy volatile-ttl`) con TTL máximo de 24 horas (`86400s`) y drenado atómico (`LRANGE` + `DEL`).
   - Los contenedores `relay`, `redis` y `cloudflared` corren con `read_only: true` y `no-new-privileges:true`.
2. **Identidad Criptográfica Verificable (`Ed25519` + `X25519`):**
   - Cada nodo posee un par `Ed25519` (para firmar su descriptor público en `GET /node-info`) y un par `X25519` (para descifrar capas Onion).
   - Al conectar a `/ws`, el cliente debe completar un **desafío-respuesta `Ed25519` en ≤ 5 segundos** (`verify_strict`). El `peer_id` se deriva localmente como `blake3(ed25519_pub || x25519_pub)`.
3. **Ocultamiento de IP mediante Saltos Cebolla (`1024` bytes constantes):**
   - Los paquetes `OnionHop` tienen siempre **1024 bytes exactos** en tránsito (`[32B ephemeral X25519 pub][12B nonce][2B ct_len][ChaCha20-Poly1305 ciphertext][random entropy padding]`).
   - Al descifrar una capa con `X25519` + `BLAKE3 KDF` + `ChaCha20-Poly1305`, el nodo solo conoce una de dos directivas:
     - `DeliverToPeer`: entrega el `CipherMessage` interno al peer conectado (o lo encola en RAM).
     - `ForwardToRelay`: rellena nuevamente el siguiente paquete a **1024 bytes con entropía aleatoria (`OsRng`)** y lo reenvía al siguiente relé por un pool WebSocket autenticado.
   - Ningún nodo individual conoce simultáneamente al emisor original, la ruta completa y el destinatario final.
4. **Resistencia a exposición de red (`Cloudflare Tunnel`):**
   - El relé no expone puertos TCP/UDP en el router ni en el host. Todo el tráfico WebSocket entra cifrado a través de `cloudflared` hacia la red interna aislada de Docker (`http://relay:8080`), con `Ping`/`Pong` cada 25s y límite de frame de `65_536` bytes + rate-limiting por conexión.
5. **Kill Switch prioritario (`WipeSignal`):**
   - Los paquetes firmados `WipeSignal` se despachan por un canal de alta prioridad (`tokio::select! biased;`) por delante de cualquier cola de mensajes normales.

---

## ¿Por qué levantar tu propio nodo privado?

| Nodos en la red | Capacidad de ocultamiento | Resistencia ante adversario global |
| :--- | :--- | :--- |
| **1 nodo** | Cifrado E2E y cero logs en disco, pero el único relé ve quién conecta con quién. | Vulnerable si el nodo único es comprometido o monitoreado. |
| **3+ nodos** | **Enrutamiento Onion multi-salto**: el nodo de entrada solo ve al cliente; el intermedio solo ve saltos opacos de 1024B; el de salida solo ve al destino. | Requiere comprometer o correlacionar simultáneamente todos los nodos de la ruta. |
| **Red comunitaria distribuida** | Diversidad de operadores, países, ASNs y túneles residenciales/VPS. | Alta resiliencia contra censura, bloqueo de IPs y análisis de tráfico. |

---

## Despliegue Rápido y Endurecido

### 1. Generar identidad criptográfica del nodo

```bash
chmod +x scripts/gen_node_keys.sh
./scripts/gen_node_keys.sh
```

Copia `.env.example` a `.env` y pega `NODE_ED25519_SEED_HEX` y `NODE_X25519_SEED_HEX`:

```bash
cp .env.example .env
```

> **Recomendación OPSEC:** Si además ejecutas el host con swap deshabilitado (`swapoff -a`) o cifrado, aseguras que las claves privadas y los mensajes en tránsito de Redis jamás toquen almacenamiento no volátil.

### 2. Configurar Cloudflare Tunnel (cero puertos abiertos)

1. En **Cloudflare Zero Trust → Networks → Tunnels → Create a tunnel** (`cloudflared`), obtén el token y asígnalo a `CLOUDFLARE_TUNNEL_TOKEN` en `.env`.
2. Configura el **Public Hostname**:
   - **Domain / Subdomain:** `relay.tudominio.com`
   - **Service Type:** `HTTP`
   - **URL:** `relay:8080` (apuntando exactamente a `http://relay:8080` en la red interna Docker).
3. Actualiza `NODE_WS_URL=wss://relay.tudominio.com/ws` en `.env`.

### 3. Compilar y levantar el nodo

```bash
docker compose up -d --build
```

Verificación de salud y descriptor público firmado:

```bash
curl -s https://relay.tudominio.com/health
curl -s https://relay.tudominio.com/node-info
```

### 4. (Opcional) Soporte CGNAT / P2P directo con `coturn`

Si deseas aportar también capacidad STUN/TURN para atravesar NATs simétricos (abriendo UDP `3478` y el rango `49152-49252` en tu firewall/router), configura `TURN_REALM`, `TURN_SECRET` y `PUBLIC_IP` en `.env` y levanta con el profile `with-turn`:

```bash
docker compose --profile with-turn up -d --build
```

---

## Comparte tu nodo

Una vez operativo, puedes publicar la URL `https://relay.tudominio.com/node-info` (junto con el fingerprint `node_id` y `ed25519_pub_hex`) para que otros clientes y operadores verifiquen criptográficamente tu nodo y lo integren como salto en sus rutas Onion.
