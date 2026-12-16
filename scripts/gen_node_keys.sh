#!/usr/bin/env bash
set -euo pipefail

# Genera semillas criptográficas de 32 bytes (64 caracteres hexadecimales)
# para la identidad Ed25519 (firma de descriptor) y X25519 (descifrado Onion).

if command -v openssl >/dev/null 2>&1; then
  ED25519_SEED=$(openssl rand -hex 32)
  X25519_SEED=$(openssl rand -hex 32)
elif [ -r /dev/urandom ]; then
  ED25519_SEED=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  X25519_SEED=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
else
  echo "Error: se requiere openssl o /dev/urandom para generar entropía segura." >&2
  exit 1
fi

echo "# Copia estas líneas en tu archivo .env"
echo "NODE_ED25519_SEED_HEX=${ED25519_SEED}"
echo "NODE_X25519_SEED_HEX=${X25519_SEED}"
