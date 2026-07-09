#!/usr/bin/env bash
set -euo pipefail

CERTS_DIR="$(cd "$(dirname "$0")/../../certs" && pwd)"
DAYS_VALID=365
KEY_BITS=2048

if ! command -v openssl &>/dev/null; then
    echo "Error: openssl is not installed. Please install it first." >&2
    exit 1
fi

mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo "=== Generating CA key and certificate ==="
openssl genrsa -out ca.key "$KEY_BITS"
openssl req -new -x509 -days "$DAYS_VALID" -key ca.key -out ca.crt \
    -subj "/C=US/ST=State/L=City/O=AI-SOC-Analyst/CN=AI-SOC-CA"

echo "=== Generating server key and CSR ==="
openssl genrsa -out server.key "$KEY_BITS"
openssl req -new -key server.key -out server.csr \
    -subj "/C=US/ST=State/L=City/O=AI-SOC-Analyst/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,DNS:*.localhost,IP:127.0.0.1"

echo "=== Signing server certificate with CA ==="
openssl x509 -req -days "$DAYS_VALID" -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out server.crt \
    -extfile <(printf "subjectAltName=DNS:localhost,DNS:*.localhost,IP:127.0.0.1")

echo "=== Setting permissions ==="
chmod 600 ca.key server.key

echo "=== Cleaning up ==="
rm -f server.csr ca.srl

echo "=== Done ==="
echo "CA certificate:     $CERTS_DIR/ca.crt"
echo "Server certificate: $CERTS_DIR/server.crt"
echo "Server key:         $CERTS_DIR/server.key"
