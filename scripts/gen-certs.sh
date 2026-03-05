#!/bin/bash
#
# Generate all certificates needed for an sZTP lab environment.
#
# Creates:
#   certificates/owner/pdc.key       -- PDC private key (root of trust)
#   certificates/owner/pdc.cert      -- PDC certificate (upload to MASA)
#   certificates/owner/owner.key     -- Owner Certificate private key
#   certificates/owner/owner.cert    -- Owner Certificate (signed by PDC)
#   certificates/tls/server.key      -- Server TLS private key
#   certificates/tls/server.crt      -- Server TLS certificate (signed by PDC, with SAN)
#
# Usage:
#   ./scripts/gen-certs.sh                       # Use default IP 10.0.0.10
#   ./scripts/gen-certs.sh 192.168.1.100         # Specify server IP
#   ./scripts/gen-certs.sh 192.168.1.100 clean   # Remove all generated certs first
#

set -euo pipefail

SERVER_IP="${1:-10.0.0.10}"
CLEAN="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"
OWNER_DIR="$BASE_DIR/certificates/owner"
TLS_DIR="$BASE_DIR/certificates/tls"

ORG="sZTP-Lab"
COUNTRY="US"
DAYS_ROOT=3650
DAYS_LEAF=365

if [ "$CLEAN" = "clean" ]; then
    echo "Cleaning generated certificates..."
    rm -f "$OWNER_DIR"/*.key "$OWNER_DIR"/*.cert "$OWNER_DIR"/*.csr "$OWNER_DIR"/*.srl
    rm -f "$TLS_DIR"/*.key "$TLS_DIR"/*.crt "$TLS_DIR"/*.csr "$TLS_DIR"/*.cnf "$TLS_DIR"/*.srl
    echo "Done."
    exit 0
fi

mkdir -p "$OWNER_DIR" "$TLS_DIR"

echo "=== Generating PDC (Pinned Domain Certificate) ==="
openssl genrsa -out "$OWNER_DIR/pdc.key" 2048
openssl req -new -x509 \
    -key "$OWNER_DIR/pdc.key" \
    -out "$OWNER_DIR/pdc.cert" \
    -days "$DAYS_ROOT" \
    -subj "/CN=sZTP-PDC/O=$ORG/C=$COUNTRY"

echo ""
echo "=== Generating Owner Certificate (signed by PDC) ==="
openssl genrsa -out "$OWNER_DIR/owner.key" 2048
openssl req -new \
    -key "$OWNER_DIR/owner.key" \
    -out "$OWNER_DIR/owner.csr" \
    -subj "/CN=sZTP-Owner/O=$ORG/C=$COUNTRY"
openssl x509 -req \
    -in "$OWNER_DIR/owner.csr" \
    -CA "$OWNER_DIR/pdc.cert" \
    -CAkey "$OWNER_DIR/pdc.key" \
    -CAcreateserial \
    -out "$OWNER_DIR/owner.cert" \
    -days "$DAYS_ROOT"
rm -f "$OWNER_DIR/owner.csr"

echo ""
echo "=== Generating Server TLS Certificate (signed by PDC, SAN=$SERVER_IP) ==="
cat > "$TLS_DIR/server-ext.cnf" << EOF
[req]
distinguished_name = req_dn
req_extensions = v3_req
prompt = no

[req_dn]
CN = sZTP Bootstrap Server
O = $ORG
C = $COUNTRY

[v3_req]
subjectAltName = @alt_names

[alt_names]
IP.1 = $SERVER_IP
EOF

openssl genrsa -out "$TLS_DIR/server.key" 2048
openssl req -new \
    -key "$TLS_DIR/server.key" \
    -out "$TLS_DIR/server.csr" \
    -config "$TLS_DIR/server-ext.cnf"
openssl x509 -req \
    -in "$TLS_DIR/server.csr" \
    -CA "$OWNER_DIR/pdc.cert" \
    -CAkey "$OWNER_DIR/pdc.key" \
    -CAcreateserial \
    -out "$TLS_DIR/server.crt" \
    -days "$DAYS_LEAF" \
    -extensions v3_req \
    -extfile "$TLS_DIR/server-ext.cnf"
rm -f "$TLS_DIR/server.csr"

echo ""
echo "=== Verifying Certificate Chain ==="
echo "PDC:"
openssl x509 -in "$OWNER_DIR/pdc.cert" -noout -subject -dates
echo ""
echo "Owner Certificate:"
openssl verify -CAfile "$OWNER_DIR/pdc.cert" "$OWNER_DIR/owner.cert"
echo ""
echo "TLS Certificate:"
openssl verify -CAfile "$OWNER_DIR/pdc.cert" "$TLS_DIR/server.crt"
echo ""
echo "TLS SAN:"
openssl x509 -in "$TLS_DIR/server.crt" -noout -text | grep -A1 "Subject Alternative"

echo ""
echo "=== Certificate generation complete ==="
echo ""
echo "Next steps:"
echo "  1. Upload certificates/owner/pdc.cert to https://masa.cisco.com"
echo "  2. Request an Ownership Voucher for your device serial number"
echo "  3. Place the .vcj file in vouchers/"
echo "  4. Copy config.yaml.example to config.yaml and update paths"
echo "  5. Download Cisco SUDI CA chain to certificates/cisco/"
