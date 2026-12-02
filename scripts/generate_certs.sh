#!/bin/bash
# Self-signed certs for dev/internal use only
# Prod: use Let's Encrypt or PKI-issued certs

set -e

CERT_DIR="${1:-/etc/imsi-catcher/certs}"
DAYS=365
HOSTNAME="${2:-imsi-catcher.local}"

echo "[*] Génération certificats SSL pour IMSI Catcher"
echo "    Répertoire: $CERT_DIR"
echo "    Hostname: $HOSTNAME"
echo ""

mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

echo "[+] Génération clé privée RSA 4096..."
openssl genrsa -out server.key 4096

echo "[+] Création CSR..."
cat > csr.conf << EOF
[req]
default_bits = 4096
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = req_ext

[dn]
C = FR
ST = France
L = Paris
O = IMSI Catcher
OU = IMSI Catcher Unit
CN = $HOSTNAME

[req_ext]
subjectAltName = @alt_names

[alt_names]
DNS.1 = $HOSTNAME
DNS.2 = localhost
IP.1 = 127.0.0.1
IP.2 = ::1
EOF

openssl req -new -key server.key -out server.csr -config csr.conf

echo "[+] Génération certificat auto-signé..."
cat > cert.conf << EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = @alt_names

[alt_names]
DNS.1 = $HOSTNAME
DNS.2 = localhost
IP.1 = 127.0.0.1
IP.2 = ::1
EOF

openssl x509 -req -in server.csr -signkey server.key -out server.crt \
    -days $DAYS -sha256 -extfile cert.conf

chmod 600 server.key
chmod 644 server.crt

rm -f csr.conf cert.conf server.csr

echo ""
echo "[+] Certificats générés avec succès!"
echo ""
echo "Fichiers:"
echo "  Clé privée:  $CERT_DIR/server.key"
echo "  Certificat:  $CERT_DIR/server.crt"
echo ""
echo "Validité: $DAYS jours"
echo ""
echo "Pour utiliser avec Flask:"
echo "  python main.py api --ssl --cert $CERT_DIR/server.crt --key $CERT_DIR/server.key"
echo ""
echo "Self-signed cert - browser warning expected"
